//! What a device says about itself beside its address while its Add Device
//! sheet is open: whether it already belongs to an account, and what kind of
//! device it is.
//!
//! Both travel in the local-network advertisement ([`crate::advert`]) and
//! the device link ([`crate::link`]), so the device the person acts on knows,
//! before any code is exchanged, whether it will make an account, join one,
//! or bring the other device into its own; and so a nearby device can be
//! drawn as what it is.
//!
//! **Both are claims**, like a device's name: anyone can advertise anything.
//! They choose what to show and which way a pairing goes, never whom to
//! trust. The code decides that, and the session's frames decide what is
//! handed over.

/// Whether a device belongs to an account and what kind it is, as it says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceClaims {
    /// Whether the device already belongs to an account. `None` when the
    /// device's Keys predates the claim and so didn't say.
    pub set_up: Option<bool>,
    pub kind: DeviceKind,
}

impl DeviceClaims {
    /// What an advertisement or link from before these claims says: nothing.
    pub const UNSTATED: Self = Self {
        set_up: None,
        kind: DeviceKind::Other,
    };
}

/// The kinds of device a client draws differently. A kind this build doesn't
/// know reads as [`Self::Other`], so a later version can add kinds without
/// older ones refusing the advertisement or link that carries one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceKind {
    MacLaptop,
    MacDesktop,
    MacMini,
    IPhone,
    IPad,
    AndroidPhone,
    AndroidTablet,
    /// A kind this build doesn't draw, or one the device didn't state.
    Other,
}

impl DeviceKind {
    /// Every kind, in wire order.
    pub const ALL: [Self; 8] = [
        Self::MacLaptop,
        Self::MacDesktop,
        Self::MacMini,
        Self::IPhone,
        Self::IPad,
        Self::AndroidPhone,
        Self::AndroidTablet,
        Self::Other,
    ];

    /// The kind's name in an advertisement's TXT record.
    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            Self::MacLaptop => "mac-laptop",
            Self::MacDesktop => "mac-desktop",
            Self::MacMini => "mac-mini",
            Self::IPhone => "iphone",
            Self::IPad => "ipad",
            Self::AndroidPhone => "android-phone",
            Self::AndroidTablet => "android-tablet",
            Self::Other => "other",
        }
    }

    /// The kind a TXT record names, ignoring ASCII case; [`Self::Other`] for
    /// a name this build doesn't know.
    #[must_use]
    pub fn from_token(token: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|kind| kind.token().eq_ignore_ascii_case(token))
            .unwrap_or(Self::Other)
    }

    /// The kind's byte in a device link.
    #[must_use]
    pub fn byte(self) -> u8 {
        match self {
            Self::MacLaptop => 1,
            Self::MacDesktop => 2,
            Self::MacMini => 3,
            Self::IPhone => 4,
            Self::IPad => 5,
            Self::AndroidPhone => 6,
            Self::AndroidTablet => 7,
            Self::Other => 0,
        }
    }

    /// The kind a link's byte names; [`Self::Other`] for a byte this build
    /// doesn't know.
    #[must_use]
    pub fn from_byte(byte: u8) -> Self {
        Self::ALL
            .into_iter()
            .find(|kind| kind.byte() == byte)
            .unwrap_or(Self::Other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_round_trips_by_token_and_by_byte() {
        for kind in DeviceKind::ALL {
            assert_eq!(DeviceKind::from_token(kind.token()), kind);
            assert_eq!(
                DeviceKind::from_token(&kind.token().to_ascii_uppercase()),
                kind
            );
            assert_eq!(DeviceKind::from_byte(kind.byte()), kind);
        }
    }

    #[test]
    fn tokens_and_bytes_are_distinct() {
        for (index, kind) in DeviceKind::ALL.iter().enumerate() {
            for other in &DeviceKind::ALL[index + 1..] {
                assert_ne!(kind.token(), other.token());
                assert_ne!(kind.byte(), other.byte());
            }
        }
    }

    /// The wire names and bytes, so a change to them is a deliberate one:
    /// it would change how every device already out there is drawn.
    #[test]
    fn the_wire_forms_are_pinned() {
        let pinned: Vec<(&str, u8)> = DeviceKind::ALL
            .iter()
            .map(|kind| (kind.token(), kind.byte()))
            .collect();
        assert_eq!(
            pinned,
            vec![
                ("mac-laptop", 1),
                ("mac-desktop", 2),
                ("mac-mini", 3),
                ("iphone", 4),
                ("ipad", 5),
                ("android-phone", 6),
                ("android-tablet", 7),
                ("other", 0),
            ]
        );
    }

    #[test]
    fn an_unknown_kind_reads_as_other() {
        assert_eq!(DeviceKind::from_token("vision-pro"), DeviceKind::Other);
        assert_eq!(DeviceKind::from_token(""), DeviceKind::Other);
        assert_eq!(DeviceKind::from_byte(0xff), DeviceKind::Other);
    }
}
