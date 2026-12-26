//! Signed evaluations and the rule for which of them counts.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{Core, Document, NoHosting};
use crate::crypto::Key;
use crate::error::{Error, Result, error, fail};
use crate::schemas::SchemaType;
use crate::uri::{CmnUri, CmnUriKind, Domain};

pub type Taste = Document<TasteCore>;

/// A verdict. The order is from most positive to most negative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TasteVerdict {
    Sweet,
    Fresh,
    Safe,
    Rotten,
    Toxic,
}

impl TasteVerdict {
    pub const ALL: [Self; 5] = [
        Self::Sweet,
        Self::Fresh,
        Self::Safe,
        Self::Rotten,
        Self::Toxic,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sweet => "sweet",
            Self::Fresh => "fresh",
            Self::Safe => "safe",
            Self::Rotten => "rotten",
            Self::Toxic => "toxic",
        }
    }
}

impl fmt::Display for TasteVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TasteVerdict {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|verdict| verdict.as_str() == text)
            .ok_or_else(|| {
                error!(
                    SchemaInvalid,
                    "{text:?} is not a verdict (sweet, fresh, safe, rotten, toxic)"
                )
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TasteCore {
    pub cmn: String,
    pub domain: Domain,
    pub key: Key,
    pub target_uri: CmnUri,
    pub verdict: TasteVerdict,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    pub tasted_at_epoch_ms: u64,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl TasteCore {
    pub fn new(
        domain: Domain,
        key: Key,
        target_uri: CmnUri,
        verdict: TasteVerdict,
        notes: Vec<String>,
        tasted_at_epoch_ms: u64,
    ) -> Self {
        Self {
            cmn: SchemaType::Taste.core_type().to_owned(),
            domain,
            key,
            target_uri,
            verdict,
            notes,
            tasted_at_epoch_ms,
            extra: Map::new(),
        }
    }
}

impl Core for TasteCore {
    const SCHEMA_TYPE: SchemaType = SchemaType::Taste;
    const URI_KIND: CmnUriKind = CmnUriKind::Taste;
    type Hosting = NoHosting;

    fn domain(&self) -> &Domain {
        &self.domain
    }

    fn key(&self) -> &Key {
        &self.key
    }

    fn declared_at_epoch_ms(&self) -> u64 {
        self.tasted_at_epoch_ms
    }

    fn check(&self) -> Result<()> {
        if self.target_uri.kind() == CmnUriKind::Taste {
            fail!(UriKindMismatch, "a taste report cannot be tasted");
        }
        Ok(())
    }
}

/// What a report is about, independent of the host in its URI: the hash of a spore
/// or mycelium, or the URI of a domain.
pub fn taste_target(uri: &CmnUri) -> String {
    uri.hash()
        .map_or_else(|| uri.to_string(), |hash| hash.to_string())
}

/// The facts of a report that decide which report is effective.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    pub verdict: TasteVerdict,
    pub tasted_at_epoch_ms: u64,
}

impl Verdict {
    /// Whether this verdict takes precedence over another by the same taster about
    /// the same target: the newer one, and at the same time the more negative one.
    pub fn supersedes(&self, other: &Self) -> bool {
        (self.tasted_at_epoch_ms, self.verdict) > (other.tasted_at_epoch_ms, other.verdict)
    }
}

/// Collects reports and keeps the effective one per taster and target.
///
/// The result does not depend on the order in which reports are added.
#[derive(Debug, Clone, Default)]
pub struct EffectiveVerdicts {
    by_taster_and_target: BTreeMap<(String, String), Verdict>,
}

impl EffectiveVerdicts {
    pub fn add(&mut self, taster: &Domain, target_uri: &CmnUri, verdict: Verdict) {
        let entry = (taster.to_string(), taste_target(target_uri));
        let current = self.by_taster_and_target.entry(entry).or_insert(verdict);
        if verdict.supersedes(current) {
            *current = verdict;
        }
    }

    pub fn add_report(&mut self, core: &TasteCore) {
        self.add(
            &core.domain,
            &core.target_uri,
            Verdict {
                verdict: core.verdict,
                tasted_at_epoch_ms: core.tasted_at_epoch_ms,
            },
        );
    }

    /// `(taster domain, target, verdict)`, sorted.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str, Verdict)> {
        self.by_taster_and_target
            .iter()
            .map(|((taster, target), verdict)| (taster.as_str(), target.as_str(), *verdict))
    }

    /// Number of effective verdicts of each kind. Every kind is present.
    pub fn counts(&self) -> BTreeMap<TasteVerdict, u64> {
        let mut counts: BTreeMap<_, _> = TasteVerdict::ALL.into_iter().map(|v| (v, 0)).collect();
        for verdict in self.by_taster_and_target.values() {
            *counts.entry(verdict.verdict).or_default() += 1;
        }
        counts
    }
}
