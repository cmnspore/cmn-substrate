//! Signing. Verification is on [`Key`](super::Key).

use ed25519_dalek::{Signer as _, SigningKey};
use serde::Serialize;

use super::{Key, Signature};
use crate::error::Result;
use crate::json::canonical_json;

/// Something that holds a private key and can sign for its public key.
pub trait Signer {
    fn key(&self) -> &Key;
    fn sign(&self, message: &[u8]) -> Result<Signature>;

    /// Sign the canonical form of a JSON value.
    fn sign_json<T: Serialize + ?Sized>(&self, value: &T) -> Result<Signature>
    where
        Self: Sized,
    {
        self.sign(canonical_json(value)?.as_bytes())
    }
}

/// An Ed25519 private key in memory. It is erased when dropped.
pub struct Ed25519Signer {
    secret: SigningKey,
    key: Key,
}

impl Ed25519Signer {
    pub fn new(secret: SigningKey) -> Result<Self> {
        let key = Key::from_ed25519(secret.verifying_key().to_bytes())?;
        Ok(Self { secret, key })
    }

    pub fn from_seed(seed: &[u8; 32]) -> Result<Self> {
        Self::new(SigningKey::from_bytes(seed))
    }
}

impl Signer for Ed25519Signer {
    fn key(&self) -> &Key {
        &self.key
    }

    fn sign(&self, message: &[u8]) -> Result<Signature> {
        Ok(Signature::from_ed25519(
            self.secret.sign(message).to_bytes(),
        ))
    }
}
