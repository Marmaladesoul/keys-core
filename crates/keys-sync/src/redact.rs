//! The one place outbound identifiers are shortened.
//!
//! Nothing the core reports carries free text: status reasons, problems and
//! activity are typed codes, and every id in them is either typed (for the
//! client to map to a name) or shortened here. So a vault's path, a full
//! node id, an address or a ticket can't reach a log through this crate.

use crate::ids::VaultId;

/// How many bytes of a hash an outbound token keeps.
const VAULT_TOKEN_BYTES: usize = 4;
/// How many bytes of an id an outbound prefix keeps.
const ID_PREFIX_BYTES: usize = 3;

/// A short token for a vault in logs: a plain truncated BLAKE3 of its id, so
/// one vault reads the same in every device's log, without its id.
#[must_use]
pub fn vault_token(vault: &VaultId) -> String {
    hex(&blake3::hash(vault.as_str().as_bytes()).as_bytes()[..VAULT_TOKEN_BYTES])
}

/// The first few bytes of an id or hash, in hex: enough to tell peers apart
/// in a log, too few to dial or fetch anything with.
#[must_use]
pub fn id_prefix(bytes: &[u8]) -> String {
    hex(&bytes[..bytes.len().min(ID_PREFIX_BYTES)])
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vault_token_is_stable_and_short() {
        let vault = VaultId::new("6F9619FF-8B86-D011-B42D-00C04FC964FF").unwrap();
        let token = vault_token(&vault);
        assert_eq!(token.len(), VAULT_TOKEN_BYTES * 2);
        assert_eq!(token, vault_token(&vault));
        assert!(!token.contains("6F96"));
    }

    #[test]
    fn a_prefix_keeps_only_a_few_bytes() {
        assert_eq!(id_prefix(&[0xab; 32]), "ababab");
        assert_eq!(id_prefix(&[0x01]), "01");
    }

    #[test]
    fn debug_forms_carry_only_prefixes() {
        let id = crate::ids::NodeId([0x5a; 32]);
        assert_eq!(format!("{id:?}"), "NodeId(5a5a5a)");
        let vault = VaultId::new("secret-looking-vault-id").unwrap();
        assert!(!format!("{vault:?}").contains("secret"));
    }
}
