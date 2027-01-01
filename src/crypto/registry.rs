//! The algorithm registry (specification chapter 07).
//!
//! This table is the only place that decides which algorithm names are accepted,
//! how long their payloads are, and whether they may still be used for new content.

use crate::error::{ErrorCode, Result, error, fail};

/// What an algorithm identifier names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AlgorithmClass {
    Hash,
    Key,
    Signature,
    Tree,
    Archive,
}

impl AlgorithmClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hash => "hash",
            Self::Key => "key",
            Self::Signature => "signature",
            Self::Tree => "tree",
            Self::Archive => "archive",
        }
    }

    pub(crate) const fn invalid(self) -> ErrorCode {
        match self {
            Self::Key => ErrorCode::InvalidKey,
            Self::Signature => ErrorCode::InvalidSignature,
            Self::Hash | Self::Tree | Self::Archive => ErrorCode::InvalidHash,
        }
    }
}

/// Lifecycle of a registered algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AlgorithmStatus {
    /// May be used for new content.
    Active,
    /// Existing content stays valid; new content must not use it.
    VerifyOnly,
    /// Broken: nothing that depends on it can be verified.
    Compromised,
}

impl AlgorithmStatus {
    pub const fn may_publish(self) -> bool {
        matches!(self, Self::Active)
    }

    pub const fn may_verify(self) -> bool {
        !matches!(self, Self::Compromised)
    }
}

/// One registry entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgorithmEntry {
    pub class: AlgorithmClass,
    pub id: &'static str,
    pub status: AlgorithmStatus,
    /// Decoded length of a `{algorithm}.{base58}` value.
    pub payload_bytes: Option<usize>,
}

pub const ALGORITHMS: &[AlgorithmEntry] = &[
    AlgorithmEntry {
        class: AlgorithmClass::Hash,
        id: "b3",
        status: AlgorithmStatus::Active,
        payload_bytes: Some(32),
    },
    AlgorithmEntry {
        class: AlgorithmClass::Key,
        id: "mldsa87",
        status: AlgorithmStatus::Active,
        payload_bytes: Some(2592),
    },
    AlgorithmEntry {
        class: AlgorithmClass::Signature,
        id: "mldsa87",
        status: AlgorithmStatus::Active,
        payload_bytes: Some(4627),
    },
    AlgorithmEntry {
        class: AlgorithmClass::Key,
        id: "ed25519",
        status: AlgorithmStatus::VerifyOnly,
        payload_bytes: Some(32),
    },
    AlgorithmEntry {
        class: AlgorithmClass::Signature,
        id: "ed25519",
        status: AlgorithmStatus::VerifyOnly,
        payload_bytes: Some(64),
    },
    AlgorithmEntry {
        class: AlgorithmClass::Tree,
        id: crate::tree::TREE_BLAKE3_NFC,
        status: AlgorithmStatus::Active,
        payload_bytes: None,
    },
    AlgorithmEntry {
        class: AlgorithmClass::Archive,
        id: "tar+zstd",
        status: AlgorithmStatus::Active,
        payload_bytes: None,
    },
];

/// Find an algorithm that may be used to verify existing content.
pub fn algorithm(class: AlgorithmClass, id: &str) -> Result<&'static AlgorithmEntry> {
    let entry = ALGORITHMS
        .iter()
        .find(|entry| entry.class == class && entry.id == id)
        .ok_or_else(|| {
            error!(
                UnsupportedAlgorithm,
                "{id:?} is not a registered {} algorithm",
                class.as_str()
            )
        })?;
    if !entry.status.may_verify() {
        fail!(
            CompromisedAlgorithm,
            "{} algorithm {id} is compromised",
            class.as_str()
        );
    }
    Ok(entry)
}

/// Find an algorithm that may be used to publish new content.
pub fn publishing_algorithm(class: AlgorithmClass, id: &str) -> Result<&'static AlgorithmEntry> {
    let entry = algorithm(class, id)?;
    if !entry.status.may_publish() {
        fail!(
            AlgorithmNotActive,
            "{} algorithm {id} may only be used to verify existing content",
            class.as_str()
        );
    }
    Ok(entry)
}

/// Split and decode a `{algorithm}.{base58}` value.
pub(crate) fn decode_value(
    class: AlgorithmClass,
    text: &str,
) -> Result<(&'static AlgorithmEntry, Vec<u8>)> {
    let invalid =
        |reason: String| crate::Error::new(class.invalid(), format!("{text:?}: {reason}"));
    let (id, payload) = text
        .split_once('.')
        .ok_or_else(|| invalid("expected {algorithm}.{base58}".into()))?;
    if id.is_empty() || payload.is_empty() {
        return Err(invalid("expected {algorithm}.{base58}".into()));
    }
    let entry = algorithm(class, id)?;
    let bytes = bs58::decode(payload)
        .into_vec()
        .map_err(|e| invalid(e.to_string()))?;
    if entry.payload_bytes != Some(bytes.len()) {
        return Err(invalid(format!(
            "payload has {} bytes, {id} requires {}",
            bytes.len(),
            entry.payload_bytes.unwrap_or_default()
        )));
    }
    Ok((entry, bytes))
}
