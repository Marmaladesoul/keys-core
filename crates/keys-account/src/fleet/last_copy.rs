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
//! A member whose latest switch intent says off ([`super::SwitchIntent`])
//! isn't counted: it may be letting the vault go at the same moment, so two
//! devices letting go together can't each count the other.
//!
//! Every fact is the other device's own word: a compromised current device
//! can claim to be up to date. That is accepted where the user decides, at
//! the device letting go.
//!
//! A device told by another to switch a vault off acts with no one there to
//! decide, on the same facts ([`FleetVault::switched_off_copies`]). The
//! intent's writer counts: a lone custodian holding the vault besides the
//! device it switches off must be able to vouch, and a compromised device
//! could enrol another to vouch for it anyway (one stolen current device
//! can drive switch-offs; the copy the client keeps recoverable is the
//! backstop, KNOWN-SECURITY-LIMITATIONS.md §5). The
//! writer checks first that its switch-off leaves some device holding the vault
//! ([`FleetVault::leaves_a_holder`]), counting switch-offs already written
//! as carried out. Neither keeps state: both read the fleet as it stands.
//! A removal carries an intent into the new fleet document signed by the
//! device that removed, which is then its writer.

use super::read::{FleetDevice, FleetVault, MemberState, held_state};
use super::record::{DeviceId, HeadHash, Holding};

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
    /// lose the vault. A device switched off isn't counted though it may
    /// still hold a copy; switching it on again counts it once more.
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
    /// devices. A member whose latest switch intent says off isn't
    /// counted: it may be letting the vault go at the same time.
    #[must_use]
    pub fn last_copy(
        &self,
        devices: &[FleetDevice],
        me: &DeviceId,
        present_head: &HeadHash,
    ) -> LastCopy {
        let copies: Vec<OtherCopy> = self
            .copies_held(|device| device == me || self.switched_off_for(device))
            .map(|(device_id, holding, ready)| {
                let state = if ready {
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
                } else {
                    CopyState::StillSettingUp
                };
                let last_seen = devices
                    .iter()
                    .find(|device| device.enrolment.device_id() == device_id)
                    .and_then(|device| device.info.as_ref())
                    .map(|info| info.last_seen);
                OtherCopy {
                    device_id,
                    state,
                    last_seen,
                }
            })
            .collect();
        if copies.is_empty() {
            LastCopy::OnlyHere
        } else {
            LastCopy::Elsewhere(copies)
        }
    }

    /// Where the vault's copies are for this device (`me`) to act on a
    /// switch-off another device wrote for it, if the latest switch intent
    /// for it says off and another device wrote it; else `None` (this
    /// device's own switch-off is its release's to act on, there and then).
    /// As [`Self::last_copy`]. Act only if
    /// [`LastCopy::up_to_date_elsewhere`].
    #[must_use]
    pub fn switched_off_copies(
        &self,
        devices: &[FleetDevice],
        me: &DeviceId,
        present_head: &HeadHash,
    ) -> Option<LastCopy> {
        self.switched_off_by_another(me)?;
        Some(self.last_copy(devices, me, present_head))
    }

    /// Whether switching the vault off for `device` leaves a member that
    /// holds its current epoch's copy: one other than `device`, not
    /// switched off itself (an intent already written counts, carried out
    /// or not).
    #[must_use]
    pub fn leaves_a_holder(&self, device: &DeviceId) -> bool {
        self.copies_held(|other| other == device || self.switched_off_for(other))
            .next()
            .is_some()
    }

    /// Whether `device` holds the current epoch's copy: a holding that
    /// names a copy and isn't released.
    #[must_use]
    pub fn holds_a_copy(&self, device: &DeviceId) -> bool {
        self.copies_held(|other| other != device).next().is_some()
    }

    /// Each member `skip` doesn't name that holds the current epoch's copy,
    /// in ascending order of device id, with its holding and whether it can
    /// open the vault (else it lacks the keyfile until next unlocked).
    fn copies_held(
        &self,
        skip: impl Fn(&DeviceId) -> bool,
    ) -> impl Iterator<Item = (DeviceId, &Holding, bool)> {
        self.members
            .iter()
            .map(|member| member.device_id)
            .filter(move |device| !skip(device))
            .filter_map(|device| {
                // A holding that names no copy, its own or a peer's, holds
                // none.
                let holding = self.current_holding(&device).filter(|holding| {
                    holding.own_head.is_some() || !holding.peer_heads.is_empty()
                })?;
                match held_state(holding) {
                    // Never here: a holding is in hand, and a release names
                    // no copy.
                    MemberState::WaitingToSync | MemberState::Released => None,
                    MemberState::NeedsUnlock => Some((device, holding, false)),
                    MemberState::Ready => Some((device, holding, true)),
                }
            })
    }
}
