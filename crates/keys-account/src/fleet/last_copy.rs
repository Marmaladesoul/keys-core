//! The last-copy guard: before this device stops holding a vault, where
//! each other device that holds it stands with this device's latest
//! changes.
//!
//! It reports facts, never a verdict, and keeps no state of its own: each
//! other member of the vault that holds its current epoch's copy is up to
//! date, behind or still setting up, from its own holding statement, with
//! when it last said it was seen. The user decides from those. A member
//! that holds nothing (waiting to sync, released, or a holding that names
//! no copy) isn't listed; with no other device holding the copy, the vault
//! is on this device alone. A device that has let the vault go says so
//! only once its released holding reaches this device's fleet document, so
//! read the fleet afresh right before asking.
//!
//! Every fact is the other device's own word: a compromised current device
//! can claim to be up to date. That is accepted.

use super::read::{FleetDevice, FleetVault, MemberState, held_state};
use super::record::{DeviceId, HeadHash};

/// Where another device stands with this device's latest changes to a
/// vault, as it says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyState {
    /// It can open the vault and has this device's present copy: the copy
    /// it lists as its latest from this device is that copy, or its own
    /// copy is that very copy.
    UpToDate,
    /// It can open the vault but hasn't said it has this device's present
    /// copy.
    Behind,
    /// It holds the copy but not the current keyfile, so it can't open the
    /// vault until the app is next unlocked there.
    StillSettingUp,
}

/// Another device that holds the vault's copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherCopy {
    pub device_id: DeviceId,
    pub state: CopyState,
    /// When it last said it was seen, in microseconds since the Unix epoch
    /// by its own clock, if it has said.
    pub last_seen: Option<u64>,
}

/// Where the vault's copies are, apart from this device's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LastCopy {
    /// No other device holds the vault's current copy: stopping here would
    /// lose the vault.
    OnlyHere,
    /// Each other device that holds it, in ascending order of device id.
    Elsewhere(Vec<OtherCopy>),
}

impl LastCopy {
    /// Whether another device is up to date, so this device can stop
    /// holding the vault without asking.
    #[must_use]
    pub fn up_to_date_elsewhere(&self) -> bool {
        matches!(self, Self::Elsewhere(copies)
            if copies.iter().any(|copy| copy.state == CopyState::UpToDate))
    }
}

impl FleetVault {
    /// Where the vault's copies are, apart from this device's (`me`), for
    /// deciding whether to stop holding it here: each other member's
    /// state, judged against `present_head`, the content hash of this
    /// device's present copy (the copy its own head names, or would name
    /// now), with when it was last seen from `devices`, the current
    /// devices.
    #[must_use]
    pub fn last_copy(
        &self,
        devices: &[FleetDevice],
        me: &DeviceId,
        present_head: &HeadHash,
    ) -> LastCopy {
        let copies: Vec<OtherCopy> = self
            .members
            .iter()
            .filter(|member| member.device_id != *me)
            .filter_map(|member| {
                // A holding that names no copy, its own or a peer's, holds
                // none.
                let holding = self.current_holding(&member.device_id).filter(|holding| {
                    holding.own_head.is_some() || !holding.peer_heads.is_empty()
                })?;
                let state = match held_state(holding) {
                    // Never here: a holding is in hand, and a release names
                    // no copy.
                    MemberState::WaitingToSync | MemberState::Released => return None,
                    MemberState::NeedsUnlock => CopyState::StillSettingUp,
                    MemberState::Ready => {
                        let has_present = holding.own_head.as_ref() == Some(present_head)
                            || holding
                                .peer_heads
                                .iter()
                                .any(|(peer, head)| peer == me && head == present_head);
                        if has_present {
                            CopyState::UpToDate
                        } else {
                            CopyState::Behind
                        }
                    }
                };
                let last_seen = devices
                    .iter()
                    .find(|device| device.enrolment.device_id() == member.device_id)
                    .and_then(|device| device.info.as_ref())
                    .map(|info| info.last_seen);
                Some(OtherCopy {
                    device_id: member.device_id,
                    state,
                    last_seen,
                })
            })
            .collect();
        if copies.is_empty() {
            LastCopy::OnlyHere
        } else {
            LastCopy::Elsewhere(copies)
        }
    }
}
