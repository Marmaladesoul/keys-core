//! A device's first copy of a vault it syncs with no copy of its own,
//! across the FFI ([`keys_sync::first_copy`]): a vault switched on for it
//! ([`crate::sync_switch`]) where it had none.
//!
//! Taking the vault up there, once the app is unlocked:
//!
//! 1. Take it up as [`crate::sync_switch`] says, with no copy to change to
//!    the keyfile [`SyncService::switched_on_keyfile`] gives: store that
//!    keyfile as the vault's, with the password the user gives for the
//!    vault, so [`crate::SyncVaultKeys`] gives both, then
//!    [`SyncService::take_up_switch_on`] and record the document.
//! 2. Once the vault's status counts peers' copies waiting
//!    (`SyncMergeStatus::PendingUnlock`), [`SyncService::take_first_copy`]
//!    keeps the newest that opens with those factors as the vault's file,
//!    at a path the client picks where no file is yet.
//! 3. Attach the engine to that file as usual
//!    ([`SyncService::attach_engine`]).
//!
//! Nothing is published from here until a copy from the document merges,
//! as for any vault switched on: the round after the engine attaches
//! merges the copy the file came from.

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use keepass_core::kdbx::Kdbx;
use keys_sync as ks;

use crate::sync_service::{SyncService, SyncVerbError, vault_id};

/// The newer peers' copies [`SyncService::take_first_copy`] skipped, by why.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, uniffi::Record)]
pub struct SyncCopiesSkipped {
    /// The copy couldn't be fetched: no peer that holds it answered.
    pub unreachable: u32,
    /// The copy fetched isn't the size or hash its signed head names.
    pub mismatched: u32,
    /// The password and keyfile don't open it: most likely a password
    /// typed wrong, where every copy is refused.
    pub key_refused: u32,
    /// Its key derivation costs more than this device runs without asking
    /// the user, so it wasn't tried.
    pub kdf_past_ceiling: u32,
    /// It isn't a KDBX file this device reads, or is damaged.
    pub unreadable: u32,
    /// Not tried: one call tries a bounded number of copies.
    pub untried: u32,
}

impl From<ks::CopiesSkipped> for SyncCopiesSkipped {
    fn from(s: ks::CopiesSkipped) -> Self {
        Self {
            unreachable: s.unreachable,
            mismatched: s.mismatched,
            key_refused: s.key_refused,
            kdf_past_ceiling: s.kdf_past_ceiling,
            unreadable: s.unreadable,
            untried: s.untried,
        }
    }
}

/// Why no first copy of a vault was kept.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SyncFirstCopyRefused {
    /// An engine is attached to the vault: it has a copy of its own.
    HasCopy,
    /// A first copy of the vault is already being taken.
    InFlight,
    /// No round has found a peer's copy due yet: ask again once the
    /// vault's status counts one waiting.
    NoneOffered,
    /// Every copy offered was skipped, for the reasons counted.
    NoneTaken { skipped: SyncCopiesSkipped },
    /// A file is already at the path given; nothing was written.
    FileExists,
    /// The copy couldn't be written at the path given.
    FileUnwritable { message: String },
}

impl From<ks::FirstCopyRefused> for SyncVerbError {
    fn from(refused: ks::FirstCopyRefused) -> Self {
        use SyncFirstCopyRefused as R;
        let reason = match refused {
            ks::FirstCopyRefused::HasCopy => R::HasCopy,
            ks::FirstCopyRefused::InFlight => R::InFlight,
            ks::FirstCopyRefused::NoneOffered => R::NoneOffered,
            ks::FirstCopyRefused::NoneTaken(skipped) => R::NoneTaken {
                skipped: skipped.into(),
            },
        };
        Self::FirstCopyRefused { reason }
    }
}

/// Opens a peer's copy as this device would open the vault's file: under
/// the KDF ceiling for a file with no recorded settings, then with the
/// password and keyfile.
struct KdbxOpener;

impl ks::CopyOpener for KdbxOpener {
    fn open(&self, copy: &[u8], key: &ks::VaultKey) -> ks::CopyOpens {
        let Ok(composite) = crate::keyfile::composite_from_factors(
            &key.password,
            key.keyfile.as_deref().map(|k| &k[..]),
        ) else {
            return ks::CopyOpens::KeyFactorsUnusable;
        };
        let Ok(read) = Kdbx::open_from_bytes(copy.to_vec()).and_then(Kdbx::read_header) else {
            return ks::CopyOpens::Unreadable;
        };
        match crate::kdf::check_unrecorded_file(&read, None) {
            Ok(()) => {}
            Err(crate::VaultError::KdfApprovalRequired { .. }) => {
                return ks::CopyOpens::KdfPastCeiling;
            }
            Err(_) => return ks::CopyOpens::Unreadable,
        }
        match read.unlock(&composite) {
            Ok(_) => ks::CopyOpens::Opens,
            Err(e) if keys_engine::error::is_key_refusal(&e) => ks::CopyOpens::KeyRefused,
            Err(_) => ks::CopyOpens::Unreadable,
        }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl SyncService {
    /// Keeps a first copy of the vault `vault_id` at `path`, for a device
    /// that syncs the vault's document with no copy of its own (a vault
    /// switched on for it, taken up with
    /// [`Self::take_up_switch_on`] once the key store gives the keyfile
    /// [`Self::switched_on_keyfile`] gives and the password the user gives
    /// for the vault). Ask once the vault's status counts peers' copies
    /// waiting (`SyncMergeStatus::PendingUnlock`). It keeps the newest
    /// peer's copy (those from devices an earlier call skipped last) that
    /// checks out
    /// against its signed head and opens with the vault's password and
    /// keyfile from [`crate::SyncVaultKeys`], written durably and
    /// atomically, never over a file already at `path`. `temp_dir`, when
    /// given, holds the write's temporary file instead of `path`'s
    /// directory, and must be on the same volume. Returns the copies
    /// skipped before it and why, and any left untried: one call tries a bounded
    /// number, copies from devices an earlier call skipped last, and one
    /// runs at a time.
    /// Attach the engine to the file next. After a `NoneTaken` refusal,
    /// ask again only when the user does (the password typed again, say),
    /// never in a loop.
    ///
    /// # Errors
    /// [`SyncVerbError::FirstCopyRefused`] with the reason:
    /// [`SyncFirstCopyRefused::NoneOffered`] (ask again once the status
    /// counts a copy waiting), [`SyncFirstCopyRefused::NoneTaken`] with
    /// what was skipped and why, [`SyncFirstCopyRefused::FileExists`],
    /// [`SyncFirstCopyRefused::FileUnwritable`] (also where the volume
    /// can't refuse an existing file atomically),
    /// [`SyncFirstCopyRefused::InFlight`], [`SyncFirstCopyRefused::HasCopy`];
    /// [`SyncVerbError::NotRunning`] unless the vault syncs;
    /// [`SyncVerbError::KeyUnavailable`] (ask again);
    /// [`SyncVerbError::KeyFactorsUnusable`];
    /// [`SyncVerbError::NodeUnavailable`], [`SyncVerbError::Transport`].
    #[uniffi::method(default(temp_dir = None))]
    pub async fn take_first_copy(
        &self,
        vault_id: String,
        path: String,
        temp_dir: Option<String>,
    ) -> Result<SyncCopiesSkipped, SyncVerbError> {
        let path = PathBuf::from(path);
        // Cheap to tell before any copy is fetched; the write below still
        // refuses one put there meanwhile.
        if taken(&path) {
            return Err(refused(SyncFirstCopyRefused::FileExists));
        }
        let first = self
            .inner
            .first_copy(self::vault_id(vault_id)?, Arc::new(KdbxOpener))
            .await?;
        let skipped = first.skipped.into();
        let temp_dir = temp_dir.map(PathBuf::from);
        tokio::task::spawn_blocking(move || keep(&path, temp_dir.as_deref(), &first.copy))
            .await
            .map_err(|e| {
                refused(SyncFirstCopyRefused::FileUnwritable {
                    message: e.to_string(),
                })
            })?
            .map_err(refused)?;
        Ok(skipped)
    }
}

fn refused(reason: SyncFirstCopyRefused) -> SyncVerbError {
    SyncVerbError::FirstCopyRefused { reason }
}

/// Whether anything is at `path`, a dangling symlink included.
fn taken(path: &Path) -> bool {
    path.symlink_metadata().is_ok()
}

/// Writes `copy` durably at `path`, never over a file already there.
fn keep(path: &Path, temp_dir: Option<&Path>, copy: &[u8]) -> Result<(), SyncFirstCopyRefused> {
    match keys_engine::save::write_new_atomically(path, copy, temp_dir) {
        Ok(()) => Ok(()),
        Err(keys_engine::EngineError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(SyncFirstCopyRefused::FileExists)
        }
        Err(e) => Err(SyncFirstCopyRefused::FileUnwritable {
            message: e.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass_core::CompositeKey;
    use keepass_core::format::{FileSignature, KdfParams, VersionFields, compute_header_hash};
    use ks::CopyOpener as _;
    use zeroize::Zeroizing;

    const PASSWORD: &[u8] = b"first-copy-test-pw";
    /// A `.keyx` keyfile whose integrity checksum fails.
    const BAD_KEYX: &[u8] = br#"<?xml version="1.0" encoding="utf-8"?>
<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash="00000000">
00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000
</Data></Key></KeyFile>"#;

    /// A fresh vault's bytes, opening with `PASSWORD` and no keyfile.
    fn vault() -> Vec<u8> {
        Kdbx::create_empty_v4(&CompositeKey::from_password(PASSWORD), "t")
            .expect("create")
            .save_to_bytes()
            .expect("save")
    }

    fn key(password: &[u8], keyfile: Option<&[u8]>) -> ks::VaultKey {
        ks::VaultKey {
            password: Zeroizing::new(password.to_vec()),
            keyfile: keyfile.map(|k| Zeroizing::new(k.to_vec())),
        }
    }

    /// `bytes` with the outer header's Argon2 memory doubled past the
    /// ceiling and the header's unkeyed hash recomputed to match.
    fn past_the_ceiling(bytes: Vec<u8>) -> Vec<u8> {
        let read = Kdbx::open_from_bytes(bytes)
            .expect("open")
            .read_header()
            .expect("header");
        let mut header = read.header().clone();
        let mut params = header.decode_kdf_params().expect("decode kdf");
        let KdfParams::Argon2 { memory_bytes, .. } = &mut params else {
            panic!("create_empty_v4 vaults use Argon2, got {params:?}");
        };
        *memory_bytes = 2 * keys_engine::kdf_cost::KdfCeiling::STANDARD.max_memory_bytes;
        let VersionFields::V4 { kdf_parameters, .. } = &mut header.version_fields else {
            panic!("create_empty_v4 vaults are KDBX4");
        };
        *kdf_parameters = params.to_var_dictionary_blob().expect("encode kdf");
        let mut forged = read.header_bytes()[..FileSignature::LEN].to_vec();
        forged.extend(header.write().expect("write header"));
        let hash = compute_header_hash(&forged);
        forged.extend_from_slice(&hash);
        forged.extend_from_slice(&read.payload_bytes()[hash.len()..]);
        forged
    }

    #[test]
    fn a_copy_opens_only_with_its_own_key_factors() {
        let copy = vault();
        assert_eq!(
            KdbxOpener.open(&copy, &key(PASSWORD, None)),
            ks::CopyOpens::Opens
        );
        assert_eq!(
            KdbxOpener.open(&copy, &key(b"typed wrong", None)),
            ks::CopyOpens::KeyRefused
        );
        // A keyfile that can't be read opens no copy at all.
        assert_eq!(
            KdbxOpener.open(&copy, &key(PASSWORD, Some(BAD_KEYX))),
            ks::CopyOpens::KeyFactorsUnusable
        );
    }

    #[test]
    fn a_first_copy_is_never_kept_over_anything_at_its_path() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("vault.kdbx");
        assert!(!taken(&path));
        assert_eq!(keep(&path, None, b"copy"), Ok(()));
        assert!(taken(&path));
        assert_eq!(
            keep(&path, None, b"another"),
            Err(SyncFirstCopyRefused::FileExists)
        );
        assert_eq!(std::fs::read(&path).expect("read"), b"copy");
    }

    #[cfg(unix)]
    #[test]
    fn a_first_copy_is_never_kept_over_a_dangling_symlink() {
        let dir = tempfile::tempdir().expect("dir");
        let link = dir.path().join("link.kdbx");
        std::os::unix::fs::symlink(dir.path().join("nowhere"), &link).expect("symlink");
        assert!(taken(&link));
        assert_eq!(
            keep(&link, None, b"copy"),
            Err(SyncFirstCopyRefused::FileExists)
        );
        assert!(!dir.path().join("nowhere").exists());
    }

    #[test]
    fn a_copy_that_is_no_vault_is_unreadable() {
        assert_eq!(
            KdbxOpener.open(b"not a vault", &key(PASSWORD, None)),
            ks::CopyOpens::Unreadable
        );
    }

    #[test]
    fn a_copy_past_the_kdf_ceiling_is_not_derived() {
        assert_eq!(
            KdbxOpener.open(&past_the_ceiling(vault()), &key(PASSWORD, None)),
            ks::CopyOpens::KdfPastCeiling
        );
    }
}
