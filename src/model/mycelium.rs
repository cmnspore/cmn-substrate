//! The signed directory of a domain.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{Core, Document, NoHosting};
use crate::crypto::{Hash, Key};
use crate::error::{Result, fail};
use crate::schemas::SchemaType;
use crate::uri::{CmnUri, CmnUriKind, Domain};

pub type Mycelium = Document<MyceliumCore>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyceliumCore {
    pub cmn: String,
    pub domain: Domain,
    pub key: Key,
    pub name: String,
    pub synopsis: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bio: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nutrients: Vec<Nutrient>,
    pub updated_at_epoch_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spores: Vec<MyceliumSpore>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tastes: Vec<MyceliumTaste>,
    /// Fields that this version does not know, kept when the directory is rewritten.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// A listed spore. `hash` identifies the entry; `id` is only a label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyceliumSpore {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub hash: Hash,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synopsis: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// A published taste report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyceliumTaste {
    pub hash: Hash,
    pub target_uri: CmnUri,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// One way to pay the domain. Fields depend on `type` and are kept as they are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nutrient {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(flatten)]
    pub fields: Map<String, Value>,
}

impl MyceliumCore {
    pub fn new(domain: Domain, key: Key, name: &str, synopsis: &str) -> Self {
        Self {
            cmn: SchemaType::Mycelium.core_type().to_owned(),
            domain,
            key,
            name: name.to_owned(),
            synopsis: synopsis.to_owned(),
            bio: None,
            nutrients: Vec::new(),
            updated_at_epoch_ms: 0,
            spores: Vec::new(),
            tastes: Vec::new(),
            extra: Map::new(),
        }
    }

    /// Set the time to `now`, or just after the previous time if the clock is behind.
    pub fn touch(&mut self, now_epoch_ms: u64) {
        self.updated_at_epoch_ms = now_epoch_ms.max(self.updated_at_epoch_ms.saturating_add(1));
    }

    /// List a spore. An entry with the same hash is updated in place.
    pub fn list_spore(&mut self, entry: MyceliumSpore) {
        match self.spores.iter_mut().find(|e| e.hash == entry.hash) {
            Some(existing) => *existing = entry,
            None => self.spores.push(entry),
        }
    }
}

impl Core for MyceliumCore {
    const SCHEMA_TYPE: SchemaType = SchemaType::Mycelium;
    const URI_KIND: CmnUriKind = CmnUriKind::Mycelium;
    type Hosting = NoHosting;

    fn domain(&self) -> &Domain {
        &self.domain
    }

    fn key(&self) -> &Key {
        &self.key
    }

    fn declared_at_epoch_ms(&self) -> u64 {
        self.updated_at_epoch_ms
    }

    fn check(&self) -> Result<()> {
        let mut seen = HashSet::new();
        for spore in &self.spores {
            if !seen.insert(&spore.hash) {
                fail!(DuplicateSporeHash, "{} is listed twice", spore.hash);
            }
        }
        Ok(())
    }
}

/// How an offered mycelium relates to the one held, when no `cmn.json` decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MyceliumOrder {
    /// Becomes current.
    Newer,
    /// The same object again. Not an error.
    Duplicate,
    /// Another object with the same time. Rejected.
    Conflict,
    /// Older than the current one. Rejected.
    Stale,
}

impl MyceliumOrder {
    pub fn of(current: (&Hash, u64), offered: (&Hash, u64)) -> Self {
        if current.0 == offered.0 {
            return Self::Duplicate;
        }
        match offered.1.cmp(&current.1) {
            std::cmp::Ordering::Greater => Self::Newer,
            std::cmp::Ordering::Equal => Self::Conflict,
            std::cmp::Ordering::Less => Self::Stale,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::crypto::{Ed25519Signer, Signer};

    fn core() -> MyceliumCore {
        let signer = Ed25519Signer::from_seed(&[7; 32]).unwrap();
        let domain = Domain::parse("example.com").unwrap();
        MyceliumCore::new(domain, signer.key().clone(), "Example", "")
    }

    #[test]
    fn time_always_moves_forward() {
        let mut core = core();
        core.touch(100);
        core.touch(50);
        assert_eq!(core.updated_at_epoch_ms, 101);
        core.touch(200);
        assert_eq!(core.updated_at_epoch_ms, 200);
    }

    #[test]
    fn listing_the_same_hash_again_updates_the_entry() {
        let mut core = core();
        let entry = |id: &str, hash: &[u8]| MyceliumSpore {
            id: Some(id.into()),
            hash: Hash::of(hash),
            name: id.into(),
            synopsis: None,
            extra: Map::new(),
        };
        core.list_spore(entry("a", b"1"));
        core.list_spore(entry("a", b"2"));
        core.list_spore(entry("b", b"1"));
        assert_eq!(core.spores.len(), 2);
        assert_eq!(core.spores[0].id.as_deref(), Some("b"));
        assert!(core.check().is_ok());
    }
}
