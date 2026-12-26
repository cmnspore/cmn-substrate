//! Evidence that a key belongs to a domain, and policy for obtaining it.

use serde::{Deserialize, Serialize};

use crate::crypto::Key;
use crate::error::{Result, fail};
use crate::uri::Domain;

/// How a key was confirmed. Ordered from weaker to stronger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyTrustClass {
    /// A Synapse node says it saw the key. Must not be remembered.
    SecondClass,
    /// The domain itself confirmed the key.
    FirstClass,
}

impl KeyTrustClass {
    pub fn weaker(self, other: Self) -> Self {
        self.min(other)
    }
}

/// A statement that `key` belongs to `domain`, and for a retired key, until when.
///
/// Obtain it from [`VerifiedDomain`](super::VerifiedDomain). The other
/// constructors are for facts that a client established earlier or accepts by
/// policy; the caller answers for them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyEvidence {
    domain: Domain,
    key: Key,
    class: KeyTrustClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retired_at_epoch_ms: Option<u64>,
}

impl KeyEvidence {
    pub(crate) fn confirmed(domain: Domain, key: Key, retired_at_epoch_ms: Option<u64>) -> Self {
        Self {
            domain,
            key,
            class: KeyTrustClass::FirstClass,
            retired_at_epoch_ms,
        }
    }

    /// A domain confirmation that the client stored earlier and still considers fresh.
    pub fn remembered(domain: Domain, key: Key, retired_at_epoch_ms: Option<u64>) -> Self {
        Self::confirmed(domain, key, retired_at_epoch_ms)
    }

    /// The word of a Synapse node.
    pub fn witnessed(domain: Domain, key: Key, retired_at_epoch_ms: Option<u64>) -> Self {
        Self {
            domain,
            key,
            class: KeyTrustClass::SecondClass,
            retired_at_epoch_ms,
        }
    }

    pub fn domain(&self) -> &Domain {
        &self.domain
    }

    pub fn key(&self) -> &Key {
        &self.key
    }

    pub fn class(&self) -> KeyTrustClass {
        self.class
    }

    pub fn retired_at_epoch_ms(&self) -> Option<u64> {
        self.retired_at_epoch_ms
    }

    /// Check that this evidence is about the given key and domain at a declared time.
    pub fn covers(&self, domain: &Domain, key: &Key, declared_at_epoch_ms: u64) -> Result<()> {
        if self.domain != *domain || self.key != *key {
            fail!(KeyUntrusted, "key {key} is not confirmed for {domain}");
        }
        if let Some(retired_at) = self.retired_at_epoch_ms
            && declared_at_epoch_ms > retired_at
        {
            fail!(
                KeyUntrusted,
                "key {key} of {domain} was retired at {retired_at}, before the content was made"
            );
        }
        Ok(())
    }
}

/// When to ask the domain again although a stored confirmation exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyTrustRefreshPolicy {
    Expired,
    Always,
    Offline,
}

/// Whether a Synapse witness is acceptable while a domain is unreachable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyTrustWitnessPolicy {
    Allow,
    RequireDomain,
}
