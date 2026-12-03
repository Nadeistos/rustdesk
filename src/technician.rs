//! Unattended access for the technician of a custom build.
//!
//! The client edition is built with the technician's Ed25519 public key (`TECH_PUBLIC_KEY`).
//! A technician PC holds the matching 32-byte seed, base64-encoded, in `technicien.key`
//! in the config directory. Instead of a password hash, it sends a signature of the
//! target PC's ID and of the connection's salt and challenge, which the client accepts
//! without a password or a click.
//! The private key never ends up in a binary, so leaked executables grant no access.
//!
//! The signature names the PC it is meant for, so a PC the technician connects to cannot
//! pass it on to another one. That only holds if the technician signs for a peer whose ID
//! the built-in rendezvous server vouched for: see the call in `client::handle_hash`.

use base::message_proto::Hash;
use hbb_common::{config::Config, log, sodiumoxide::crypto::sign};

const KEY_FILE: &str = "technicien.key";
const CONTEXT: &[u8] = b"les-solutions-technicien-v2\0";

fn signed_message(peer_id: &str, hash: &Hash) -> Vec<u8> {
    let mut msg = CONTEXT.to_vec();
    // Length-prefixed so adjacent fields cannot alias.
    for field in [peer_id, hash.salt.as_str(), hash.challenge.as_str()] {
        msg.extend_from_slice(&(field.len() as u64).to_le_bytes());
        msg.extend_from_slice(field.as_bytes());
    }
    msg
}

/// Login "password" for this connection to `peer_id`, if this PC holds a technician key.
pub fn login_signature(peer_id: &str, hash: &Hash) -> Option<Vec<u8>> {
    let path = Config::path(KEY_FILE);
    let content = std::fs::read_to_string(&path).ok()?;
    let seed = match crate::decode64(content.trim()) {
        Ok(seed) => seed,
        Err(e) => {
            log::error!("Invalid technician key in {:?}: {}", path, e);
            return None;
        }
    };
    let Some(seed) = sign::Seed::from_slice(&seed) else {
        log::error!("Invalid technician key length in {:?}", path);
        return None;
    };
    let (_, sk) = sign::keypair_from_seed(&seed);
    Some(
        sign::sign_detached(&signed_message(peer_id, hash), &sk)
            .to_bytes()
            .to_vec(),
    )
}

/// Whether `password` is a valid technician signature for this connection to this PC.
pub fn verify_login_signature(password: &[u8], hash: &Hash) -> bool {
    let Some(pk) = option_env!("TECH_PUBLIC_KEY").filter(|s| !s.is_empty()) else {
        return false;
    };
    verify_with_key(pk, &Config::get_id(), password, hash)
}

fn verify_with_key(pk_base64: &str, my_id: &str, password: &[u8], hash: &Hash) -> bool {
    if password.len() != sign::SIGNATUREBYTES || my_id.is_empty() {
        return false;
    }
    let Some(pk) = crate::common::get_rs_pk(pk_base64) else {
        log::error!("Invalid TECH_PUBLIC_KEY");
        return false;
    };
    let Ok(sig) = sign::Signature::from_bytes(password) else {
        return false;
    };
    sign::verify_detached(&sig, &signed_message(my_id, hash), &pk)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(challenge: &str) -> Hash {
        Hash {
            salt: "salt".to_owned(),
            challenge: challenge.to_owned(),
            ..Default::default()
        }
    }

    #[test]
    fn signature_only_valid_for_its_pc_challenge_and_key() {
        let (pk, sk) = sign::gen_keypair();
        let pk = crate::encode64(pk.0);
        let sig = sign::sign_detached(&signed_message("123456789", &hash("abc123")), &sk)
            .to_bytes()
            .to_vec();
        assert!(verify_with_key(&pk, "123456789", &sig, &hash("abc123")));
        assert!(!verify_with_key(&pk, "987654321", &sig, &hash("abc123")));
        assert!(!verify_with_key(&pk, "123456789", &sig, &hash("abc124")));
        let (other, _) = sign::gen_keypair();
        let other = crate::encode64(other.0);
        assert!(!verify_with_key(&other, "123456789", &sig, &hash("abc123")));
        assert!(!verify_with_key(&pk, "123456789", &sig[..32], &hash("abc123")));
    }

    #[test]
    fn signed_fields_cannot_alias() {
        let mut shifted = hash("abc123");
        shifted.salt = "9salt".to_owned();
        assert_ne!(
            signed_message("123456789", &hash("abc123")),
            signed_message("12345678", &shifted)
        );
        let (pk, sk) = sign::gen_keypair();
        let sig = sign::sign_detached(&signed_message("", &hash("abc123")), &sk)
            .to_bytes()
            .to_vec();
        assert!(!verify_with_key(&crate::encode64(pk.0), "", &sig, &hash("abc123")));
    }
}
