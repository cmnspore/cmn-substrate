//! Hashes, keys, and signatures that are valid by construction.

use std::fmt;
use std::str::FromStr;

use ed25519_dalek::{Signature as DalekSignature, VerifyingKey as DalekVerifyingKey};
use ml_dsa::{
    EncodedSignature as MlDsaEncodedSignature, EncodedVerifyingKey as MlDsaEncodedVerifyingKey,
    MlDsa87, Signature as MlDsaSignature, VerifyingKey as MlDsaVerifyingKey,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::registry::{AlgorithmClass, decode_value};
use crate::error::{Error, Result, error, fail};
use crate::json::canonical_json;

macro_rules! text_value {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(String);

        impl $name {
            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub fn into_string(self) -> String {
                self.0
            }
        }

        impl std::ops::Deref for $name {
            type Target = str;
            fn deref(&self) -> &str {
                &self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Debug::fmt(&self.0, f)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> String {
                value.0
            }
        }

        impl PartialEq<str> for $name {
            fn eq(&self, other: &str) -> bool {
                self.0 == other
            }
        }

        impl PartialEq<&str> for $name {
            fn eq(&self, other: &&str) -> bool {
                self.0 == *other
            }
        }

        impl PartialEq<String> for $name {
            fn eq(&self, other: &String) -> bool {
                &self.0 == other
            }
        }

        impl FromStr for $name {
            type Err = Error;
            fn from_str(text: &str) -> Result<Self> {
                Self::parse(text)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                Self::parse(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
            }
        }
    };
}
pub(crate) use text_value;

text_value!(
    /// A content hash, `{algorithm}.{base58}`, with a payload of the registered length.
    Hash
);
text_value!(
    /// A public key, `{algorithm}.{base58}`, that is a usable point on its curve.
    Key
);
text_value!(
    /// A signature, `{algorithm}.{base58}`, with a payload of the registered length.
    Signature
);

fn encode(id: &str, bytes: &[u8]) -> String {
    format!("{id}.{}", bs58::encode(bytes).into_string())
}

impl Hash {
    pub fn parse(text: &str) -> Result<Self> {
        let (entry, bytes) = decode_value(AlgorithmClass::Hash, text)?;
        // Base58 has one spelling per byte string, so this never changes valid input.
        Ok(Self(encode(entry.id, &bytes)))
    }

    /// Wrap a computed BLAKE3 digest.
    pub fn from_blake3(digest: [u8; 32]) -> Self {
        Self(encode("b3", &digest))
    }

    /// BLAKE3 hash of bytes held in memory.
    pub fn of(bytes: &[u8]) -> Self {
        Self::from_blake3(*blake3::hash(bytes).as_bytes())
    }

    /// Hash of the canonical form of a JSON value.
    pub fn of_json<T: Serialize + ?Sized>(value: &T) -> Result<Self> {
        Ok(Self::of(canonical_json(value)?.as_bytes()))
    }

    /// The decoded digest.
    pub fn digest(&self) -> Result<[u8; 32]> {
        let (_, bytes) = decode_value(AlgorithmClass::Hash, &self.0)?;
        bytes
            .try_into()
            .map_err(|_| error!(InvalidHash, "{self} is not a 32-byte hash"))
    }
}

impl Key {
    pub fn parse(text: &str) -> Result<Self> {
        let (entry, bytes) = decode_value(AlgorithmClass::Key, text)?;
        match entry.id {
            "ed25519" => {
                ed25519_verifying_key(&bytes)?;
            }
            "mldsa87" => {
                mldsa87_verifying_key(&bytes)?;
            }
            other => {
                fail!(
                    UnsupportedAlgorithm,
                    "{other:?} is not a supported key algorithm"
                );
            }
        }
        Ok(Self(encode(entry.id, &bytes)))
    }

    pub fn from_ed25519(bytes: [u8; 32]) -> Result<Self> {
        ed25519_verifying_key(&bytes)?;
        Ok(Self(encode("ed25519", &bytes)))
    }

    pub fn from_mldsa87(bytes: &[u8]) -> Result<Self> {
        mldsa87_verifying_key(bytes)?;
        Ok(Self(encode("mldsa87", bytes)))
    }

    /// The algorithm identifier, e.g. `mldsa87` or `ed25519`.
    pub fn algorithm(&self) -> &str {
        self.0.split('.').next().unwrap_or_default()
    }

    /// The decoded public key bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        decode_value(AlgorithmClass::Key, &self.0).map(|(_, bytes)| bytes)
    }

    /// Verify a signature over raw bytes.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<()> {
        let (key_entry, key_bytes) = decode_value(AlgorithmClass::Key, &self.0)?;
        let (signature_entry, signature_bytes) =
            decode_value(AlgorithmClass::Signature, &signature.0)?;
        if key_entry.id != signature_entry.id {
            fail!(
                SignatureInvalid,
                "a {} signature cannot be verified with a {} key",
                signature_entry.id,
                key_entry.id
            );
        }
        match key_entry.id {
            "ed25519" => {
                let signature_bytes: [u8; 64] = signature_bytes
                    .try_into()
                    .map_err(|_| error!(InvalidSignature, "signature is not 64 bytes"))?;
                ed25519_verifying_key(&key_bytes)?
                    .verify_strict(message, &DalekSignature::from_bytes(&signature_bytes))
                    .map_err(|_| error!(SignatureInvalid, "signature does not match key {self}"))
            }
            "mldsa87" => {
                let key = mldsa87_verifying_key(&key_bytes)?;
                let encoded =
                    MlDsaEncodedSignature::<MlDsa87>::try_from(signature_bytes.as_slice())
                        .map_err(|_| {
                            error!(InvalidSignature, "an mldsa87 signature has 4627 bytes")
                        })?;
                let sig = MlDsaSignature::<MlDsa87>::decode(&encoded).ok_or_else(|| {
                    error!(InvalidSignature, "invalid mldsa87 signature encoding")
                })?;
                if key.verify_with_context(message, b"", &sig) {
                    Ok(())
                } else {
                    fail!(SignatureInvalid, "signature does not match key {self}");
                }
            }
            other => {
                fail!(
                    UnsupportedAlgorithm,
                    "{other:?} is not a supported signature algorithm"
                );
            }
        }
    }

    /// Verify a signature over the canonical form of a JSON value.
    pub fn verify_json<T: Serialize + ?Sized>(
        &self,
        value: &T,
        signature: &Signature,
    ) -> Result<()> {
        self.verify(canonical_json(value)?.as_bytes(), signature)
    }
}

fn ed25519_verifying_key(bytes: &[u8]) -> Result<DalekVerifyingKey> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| error!(InvalidKey, "an ed25519 key has 32 bytes"))?;
    let key = DalekVerifyingKey::from_bytes(&bytes)
        .map_err(|_| error!(InvalidKey, "not a point on the ed25519 curve"))?;
    if key.is_weak() {
        fail!(InvalidKey, "weak ed25519 key (small-order point)");
    }
    Ok(key)
}

fn mldsa87_verifying_key(bytes: &[u8]) -> Result<MlDsaVerifyingKey<MlDsa87>> {
    let encoded = MlDsaEncodedVerifyingKey::<MlDsa87>::try_from(bytes)
        .map_err(|_| error!(InvalidKey, "an mldsa87 key has 2592 bytes"))?;
    Ok(MlDsaVerifyingKey::<MlDsa87>::decode(&encoded))
}

impl Signature {
    pub fn parse(text: &str) -> Result<Self> {
        let (entry, bytes) = decode_value(AlgorithmClass::Signature, text)?;
        Ok(Self(encode(entry.id, &bytes)))
    }

    pub fn from_ed25519(bytes: [u8; 64]) -> Self {
        Self(encode("ed25519", &bytes))
    }

    pub fn from_mldsa87(bytes: &[u8]) -> Result<Self> {
        let encoded = MlDsaEncodedSignature::<MlDsa87>::try_from(bytes)
            .map_err(|_| error!(InvalidSignature, "an mldsa87 signature has 4627 bytes"))?;
        if MlDsaSignature::<MlDsa87>::decode(&encoded).is_none() {
            fail!(InvalidSignature, "invalid mldsa87 signature encoding");
        }
        Ok(Self(encode("mldsa87", bytes)))
    }
}
