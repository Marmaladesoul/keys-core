//! Account identity for Keys.
//!
//! An account is one person's: one identity key, one encryption key and one
//! recovery key, shared by all of their devices, and a set of devices, each
//! with keys of its own. The key sets themselves, their stored forms and the
//! list of everything the account identity key signs live in
//! [`keys_pairing::keys`], because pairing binds them; this crate holds what
//! sits on top:
//!
//! - [`backup`]: the disaster-recovery backup file, sealed to the
//!   account's backup key and opened with the recovery code.
//! - [`add_device`]: what travels down a device pairing's verified
//!   session: the new device's keys one way, the pairing bundle the other.
//! - [`mod@recovery_code`]: the recovery secret written out for a person to
//!   record, and read back, with check characters that point at a typo.
//! - [`enrolment`]: the account-signed statement that makes a device one of
//!   the account's.
//! - [`statement`]: what a device writes into the account's documents,
//!   signed by its own signing key, which its enrolment certifies.
//! - [`vault_head`]: a vault document's signed head records, the account's
//!   roster of devices, and the checks a reader makes before it fetches
//!   anything.
//! - [`vault_readers`]: whose copies of a vault a device reads, where
//!   another account's devices write it too.
//! - [`fleet`]: the account's fleet document, sealed under the fleet key:
//!   the roster, tombstones, vault index, holdings and settings, and how a
//!   reader reduces its entries to one view of the account.
//! - [`friendship`]: the document two accounts share once their people have
//!   verified each other, and what each tells the other there.

// The adversarial hooks forge what a client must refuse; a release build
// with them in is a mistake, never a configuration.
#[cfg(all(feature = "adversarial", not(debug_assertions)))]
compile_error!("keys-account's `adversarial` feature is for test drivers' debug builds only");

pub mod add_device;
pub mod backup;
mod device_code;
pub mod enrolment;
pub mod fleet;
pub mod friendship;
pub mod recovery_code;
mod short_code;
mod signature;
pub mod statement;
mod ticket;
pub mod vault_head;
pub mod vault_readers;

#[cfg(test)]
mod test_support;

pub use add_device::{AddDeviceError, NewDevice, PairingBundle, ThisDevice};
pub use device_code::DeviceCode;
pub use enrolment::{DeviceEnrolment, EnrolmentError, EnrolmentRequest};
pub use recovery_code::{
    RecoveryCodeError, check_recovery_code, parse_recovery_code, recovery_code,
};
pub use statement::{
    Placement, Statement, StatementError, StatementKind, UncheckedStatement, next_sequence,
};
pub use ticket::WriteAccess;
pub use vault_head::{
    AcceptedHead, HeadIgnored, HeadRefused, Roster, RosterError, VaultHead, accept_vault_head,
    head_to_fetch, sign_vault_head,
};
pub use vault_readers::{
    AccountIdentity, MAX_DEVICES_PER_OTHER_ACCOUNT, MAX_OTHER_ACCOUNTS, OtherAccountRefused,
    OtherAccounts, VaultReaders,
};
