//! Changing the account's recovery code across the FFI.
//!
//! The device changing it makes the new code ([`NewRecoveryCode::make`]),
//! shows it once, and has the person type it back
//! ([`NewRecoveryCode::typed_back`]), so the account never moves to a code
//! nobody wrote down: only what comes of that plans the change
//! ([`FleetSuccession::plan_new_recovery_code`](crate::FleetSuccession::plan_new_recovery_code)).
//! The change also replaces the account's identity and encryption keys, and
//! is written and served as Lost or Stolen's replacement is.
//!
//! Signed by the old code, the change is followed by every other device by
//! itself. Without the old code only the account's keys sign it, which a
//! lost device holds too, so each other device asks its user first
//! ([`NewRecoveryCodeAsks`]), showing twelve characters to compare with those
//! on the device that made the change
//! ([`PairingAccountKeys::new_recovery_code_characters`]).
//! Their yes hands back which change was asked about, and counts for no
//! other. Until then the old code stands on that device and outranks the
//! change
//! ([`FleetSuccession::follow_move`](crate::FleetSuccession::follow_move)).

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use keys_account::fleet::{RecoveryChangeAsks, RecoveryChangeId};
use keys_account::{RecoveryCodeError, check_recovery_code};
use keys_pairing::{AccountKeys, RecoverySecret};
use zeroize::Zeroizing;

use crate::account::{AccountFfiError, RecoveryCodeCheck};
use crate::pairing::PairingAccountKeys;

/// A typed code that isn't the one asked for.
#[derive(uniffi::Error, thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewRecoveryCodeError {
    /// Why, as for any typed code; never [`RecoveryCodeCheck::Valid`].
    /// [`RecoveryCodeCheck::NotThisAccount`] is a well-formed code that isn't
    /// the new one.
    #[error("not the new recovery code")]
    NotTheNewCode { check: RecoveryCodeCheck },
}

impl From<RecoveryCodeError> for NewRecoveryCodeError {
    fn from(error: RecoveryCodeError) -> Self {
        Self::NotTheNewCode {
            check: Err::<(), _>(error).into(),
        }
    }
}

/// A recovery code with the account keys made under it.
struct CodeAndKeys {
    secret: Arc<RecoverySecret>,
    account: Arc<PairingAccountKeys>,
}

/// A new recovery code for an account that has one, made here and not yet
/// written down. Each comes with account keys of its own, so one code never
/// stands for two changes.
#[derive(uniffi::Object)]
pub struct NewRecoveryCode {
    inner: Arc<CodeAndKeys>,
}

#[uniffi::export]
impl NewRecoveryCode {
    /// Makes one. Nothing is stored: dropped before it is used, it leaves
    /// nothing behind.
    ///
    /// # Errors
    /// [`AccountFfiError::Random`].
    #[uniffi::constructor]
    pub fn make() -> Result<Arc<Self>, AccountFfiError> {
        let (keys, secret) = AccountKeys::generate().map_err(|_| AccountFfiError::Random)?;
        Ok(Arc::new(Self {
            inner: Arc::new(CodeAndKeys {
                secret: Arc::new(secret),
                account: Arc::new(PairingAccountKeys {
                    inner: Arc::new(keys),
                }),
            }),
        }))
    }

    /// The code, `XXXX-XXXX-…`, for the person to write down. It is the
    /// secret itself: show it once, never log it.
    #[must_use]
    pub fn recovery_code(&self) -> String {
        keys_account::recovery_code(&self.inner.secret).to_string()
    }

    /// The code as the person typed it back from what they wrote down.
    ///
    /// # Errors
    /// [`NewRecoveryCodeError::NotTheNewCode`]: ask again.
    pub fn typed_back(
        &self,
        typed: String,
    ) -> Result<Arc<CheckedRecoveryCode>, NewRecoveryCodeError> {
        let typed = Zeroizing::new(typed);
        check_recovery_code(&typed, &self.inner.secret.public_key())?;
        Ok(Arc::new(CheckedRecoveryCode {
            inner: Arc::clone(&self.inner),
        }))
    }
}

/// A new recovery code its person has typed, so has written down: what a
/// change of the code is planned with.
#[derive(uniffi::Object)]
pub struct CheckedRecoveryCode {
    inner: Arc<CodeAndKeys>,
}

impl CheckedRecoveryCode {
    pub(crate) fn secret(&self) -> &Arc<RecoverySecret> {
        &self.inner.secret
    }

    pub(crate) fn account(&self) -> &AccountKeys {
        &self.inner.account.inner
    }
}

#[uniffi::export]
impl CheckedRecoveryCode {
    /// The new code for a change that stopped part way: `new_account`, the
    /// keys stored before it wrote anything ([`Self::new_account`]), and the
    /// new code typed again, which is never stored. Plan it with the fleet
    /// key, ticket and re-keyed vaults kept from the first run too, and the
    /// same survivors: once the change itself is in the old document, the
    /// same code to another document, or keeping other devices, is refused.
    ///
    /// # Errors
    /// [`NewRecoveryCodeError::NotTheNewCode`].
    #[uniffi::constructor]
    pub fn again(
        new_account: Arc<PairingAccountKeys>,
        typed: String,
    ) -> Result<Arc<Self>, NewRecoveryCodeError> {
        let typed = Zeroizing::new(typed);
        let secret = check_recovery_code(&typed, &new_account.inner.recovery_public_key())?;
        Ok(Arc::new(Self {
            inner: Arc::new(CodeAndKeys {
                secret: Arc::new(secret),
                account: new_account,
            }),
        }))
    }

    /// The account's new keys, under the new code. Store their stored form
    /// before writing anything, so a change that stops part way can be
    /// planned again ([`Self::again`]).
    #[must_use]
    pub fn new_account(&self) -> Arc<PairingAccountKeys> {
        Arc::clone(&self.inner.account)
    }
}

#[uniffi::export]
impl PairingAccountKeys {
    /// The characters the account's other devices are asked with about the
    /// change to this account's recovery code, when the old one didn't sign
    /// it ([`NewRecoveryCodeAsks::characters`]). The same for as long as the
    /// account keeps that code.
    ///
    /// Show them only on the device that made the change, for as long as
    /// another has yet to follow
    /// ([`crate::SyncAccountStatus::yet_to_follow`]). Nothing here says which
    /// device that is, or whether the code was ever changed: on a device that
    /// only followed, they would vouch for somebody else's change. So a client
    /// that remembers having made one remembers its recovery key
    /// ([`crate::PairingAccountPublicKeys::recovery`]), and shows these only
    /// while the account's is still that one.
    #[must_use]
    pub fn new_recovery_code_characters(&self) -> String {
        RecoveryChangeId::of(self.inner.recovery_public_key())
            .characters()
            .to_string()
    }
}

/// A new recovery code the old one didn't sign, waiting for this device's
/// user: of several waiting, the highest-ranked.
///
/// Ask whether all twelve `characters` are the ones on the device they made
/// the new code on, and say to compare with that device only: every device
/// asked shows the same ones, whoever made the change. A user who made no new code,
/// or sees others there, answers no, which is Lost or Stolen.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NewRecoveryCodeAsks {
    /// Which change this is. A yes hands back the one that was on the screen,
    /// never one read from the status again: another may have come since.
    ///
    /// It is the new recovery key
    /// ([`crate::PairingAccountPublicKeys::recovery`]). A device that kept the
    /// new account keys of a change it made, and stopped before moving, says
    /// yes with their recovery key, without asking its user, whichever change
    /// this is. Refused as
    /// [`MovedOn`](crate::SyncRemovalRefused::MovedOn), its own isn't waiting,
    /// and this one is somebody else's.
    pub change: Vec<u8>,
    /// `XXXX-XXXX-XXXX`. Not a secret.
    pub characters: String,
    /// Whether the change keeps this device. One that doesn't can't be
    /// followed from here: add this device again from one that changed, or
    /// answer with Lost or Stolen.
    pub keeps_this_device: bool,
}

impl From<RecoveryChangeAsks> for NewRecoveryCodeAsks {
    fn from(asks: RecoveryChangeAsks) -> Self {
        Self {
            change: asks.change.as_bytes().to_vec(),
            characters: asks.characters.to_string(),
            keeps_this_device: asks.keeps_me,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn not_the_new_code(check: RecoveryCodeCheck) -> NewRecoveryCodeError {
        NewRecoveryCodeError::NotTheNewCode { check }
    }

    #[test]
    fn only_the_code_shown_types_back_and_it_has_one_set_of_keys() {
        let new = NewRecoveryCode::make().expect("rng");
        let other = NewRecoveryCode::make().expect("rng");
        let shown = new.recovery_code();
        assert_eq!(
            new.typed_back(other.recovery_code()).err(),
            Some(not_the_new_code(RecoveryCodeCheck::NotThisAccount))
        );
        assert_eq!(
            new.typed_back(String::new()).err(),
            Some(not_the_new_code(RecoveryCodeCheck::WrongLength {
                characters: 0
            }))
        );

        let checked = new.typed_back(shown.to_lowercase()).expect("the code");
        let twice = new.typed_back(shown.clone()).expect("the code");
        let keys = checked.new_account();
        assert_eq!(keys.stored_form(), twice.new_account().stored_form());
        assert_eq!(keys.check_recovery_code(shown), RecoveryCodeCheck::Valid);
    }

    #[test]
    fn a_change_cut_short_takes_up_its_stored_keys_with_their_code_only() {
        let new = NewRecoveryCode::make().expect("rng");
        let keys = new
            .typed_back(new.recovery_code())
            .expect("the code")
            .new_account();
        let stored = PairingAccountKeys::from_stored(keys.stored_form()).expect("reads");
        let again =
            CheckedRecoveryCode::again(stored.clone(), new.recovery_code()).expect("the code");
        assert_eq!(again.new_account().stored_form(), keys.stored_form());
        let other = NewRecoveryCode::make().expect("rng");
        assert_eq!(
            CheckedRecoveryCode::again(stored, other.recovery_code()).err(),
            Some(not_the_new_code(RecoveryCodeCheck::NotThisAccount))
        );
    }
}
