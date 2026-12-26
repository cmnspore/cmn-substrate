//! Spores: signed, content-addressed directories of files.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{Bond, BondRelation, Core, Document};
use crate::crypto::{AlgorithmClass, Hash, Key, algorithm, publishing_algorithm};
use crate::error::{Result, error, fail};
use crate::schemas::SchemaType;
use crate::tree::{TREE_BLAKE3_NFC, Tree};
use crate::uri::{CmnUri, CmnUriKind, Domain};

pub type Spore = Document<SporeCore>;

/// What the content is, signed by its author.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SporeCore {
    pub cmn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    /// Display label. Never compared or ordered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub domain: Domain,
    pub key: Key,
    pub synopsis: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intent: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mutations: Vec<String>,
    pub size_bytes: u64,
    pub updated_at_epoch_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bonds: Vec<Bond>,
    pub tree: SporeTree,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// The files, as signed by the author.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SporeTree {
    pub algorithm: String,
    /// Root hash of the content tree.
    pub hash: Hash,
    /// File to open first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl SporeCore {
    pub fn bonds_of(&self, relation: &BondRelation) -> impl Iterator<Item = &Bond> {
        self.bonds
            .iter()
            .filter(move |bond| bond.relation == *relation)
    }

    pub fn spawned_from(&self) -> Option<&CmnUri> {
        self.bonds_of(&BondRelation::SpawnedFrom)
            .map(|bond| &bond.uri)
            .next()
    }

    /// Whether every given spore is the target of a direct bond of this relation.
    /// Targets are compared by hash, so the host in a URI does not matter.
    pub fn has_bonds_to(&self, relation: &BondRelation, targets: &[CmnUri]) -> bool {
        targets.iter().all(|target| {
            self.bonds_of(relation)
                .any(|bond| bond.uri.same_object(target))
        })
    }

    /// Whether this spore defines a strain: it directly extends an accepted root.
    pub fn is_strain_definition(&self, accepted_roots: &[CmnUri]) -> bool {
        accepted_roots
            .iter()
            .any(|root| self.has_bonds_to(&BondRelation::Extends, std::slice::from_ref(root)))
    }

    /// Check delivered files against the signed hash and exact size.
    ///
    /// `tree` has to be built from **every** delivered entry.
    pub fn verify_content(&self, tree: &Tree) -> Result<()> {
        algorithm(AlgorithmClass::Tree, &self.tree.algorithm)?;
        if tree.algorithm() != self.tree.algorithm {
            fail!(
                UnsupportedAlgorithm,
                "content was hashed with {}, the spore uses {}",
                tree.algorithm(),
                self.tree.algorithm
            );
        }
        if *tree.hash() != self.tree.hash {
            fail!(
                TreeHashMismatch,
                "the author signed {}, the delivered files are {}",
                self.tree.hash,
                tree.hash()
            );
        }
        if tree.size_bytes() != self.size_bytes {
            fail!(
                SizeMismatch,
                "the author signed {} bytes, {} were delivered",
                self.size_bytes,
                tree.size_bytes()
            );
        }
        check_entry(self.tree.entry.as_deref(), tree)
    }
}

fn check_entry(entry: Option<&str>, tree: &Tree) -> Result<()> {
    if let Some(entry) = entry
        && tree.file(entry).is_none()
    {
        fail!(
            TreeEntryMissing,
            "tree.entry {entry:?} is not a file in the content"
        );
    }
    Ok(())
}

impl Core for SporeCore {
    const SCHEMA_TYPE: SchemaType = SchemaType::Spore;
    const URI_KIND: CmnUriKind = CmnUriKind::Spore;
    type Hosting = SporeHosting;

    fn domain(&self) -> &Domain {
        &self.domain
    }

    fn key(&self) -> &Key {
        &self.key
    }

    fn declared_at_epoch_ms(&self) -> u64 {
        self.updated_at_epoch_ms
    }
}

/// Whether a host serves content without authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    Public,
    Restricted,
}

impl Access {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Restricted => "restricted",
        }
    }
}

/// How one host offers a spore. Not part of the spore's hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SporeHosting {
    pub access: Access,
    /// Whether third parties may re-host the content.
    pub replicable: bool,
    pub dist: Vec<SporeDist>,
}

/// One way to obtain the content. Clients skip types they do not know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum SporeDist {
    /// Served by the host's `archive` endpoint.
    Archive {},
    /// Served by the host's `tree` endpoint.
    Tree {},
    /// Where the source repository lives. For people; never fetched.
    Git {
        url: String,
        #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
        git_ref: Option<String>,
    },
    Ipfs {
        cid: String,
    },
    #[serde(untagged)]
    Other(Map<String, Value>),
}

impl SporeDist {
    pub fn kind(&self) -> &str {
        match self {
            Self::Archive {} => "archive",
            Self::Tree {} => "tree",
            Self::Git { .. } => "git",
            Self::Ipfs { .. } => "ipfs",
            Self::Other(fields) => fields.get("type").and_then(Value::as_str).unwrap_or(""),
        }
    }
}

/// `spore.core.json`: the part of the description that its author maintains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SporeDraft {
    #[serde(rename = "$schema")]
    pub schema: String,
    pub cmn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<Domain>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<Key>,
    pub synopsis: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intent: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mutations: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bonds: Vec<Bond>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree: Option<DraftTree>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftTree {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl SporeDraft {
    pub fn new(name: &str, synopsis: &str) -> Self {
        Self {
            schema: SchemaType::SporeCore.url().to_owned(),
            cmn: SchemaType::SporeCore.core_type().to_owned(),
            id: None,
            name: name.to_owned(),
            version: None,
            domain: None,
            key: None,
            synopsis: synopsis.to_owned(),
            intent: Vec::new(),
            license: None,
            mutations: Vec::new(),
            bonds: Vec::new(),
            tree: None,
            extra: Map::new(),
        }
    }

    /// Validate and parse a `spore.core.json` document.
    pub fn from_value(document: &Value) -> Result<Self> {
        SchemaType::SporeCore.validate(document)?;
        Self::deserialize(document).map_err(|e| error!(SchemaInvalid, "{e}"))
    }

    pub fn tree_algorithm(&self) -> &str {
        self.tree
            .as_ref()
            .and_then(|tree| tree.algorithm.as_deref())
            .unwrap_or(TREE_BLAKE3_NFC)
    }

    /// Complete the draft to the core that is signed.
    pub fn into_core(
        self,
        domain: &Domain,
        key: &Key,
        tree: &Tree,
        updated_at_epoch_ms: u64,
        spawned_from: Option<CmnUri>,
    ) -> Result<SporeCore> {
        if let Some(declared) = &self.domain
            && declared != domain
        {
            fail!(
                DomainMismatch,
                "spore.core.json names {declared}, publishing as {domain}"
            );
        }
        if let Some(declared) = &self.key
            && declared != key
        {
            fail!(
                KeyUntrusted,
                "spore.core.json names key {declared}, {domain} signs with {key}"
            );
        }
        publishing_algorithm(AlgorithmClass::Tree, self.tree_algorithm())?;
        if tree.algorithm() != self.tree_algorithm() {
            fail!(
                UnsupportedAlgorithm,
                "content was hashed with {}",
                tree.algorithm()
            );
        }
        let draft_tree = self.tree.unwrap_or_default();
        check_entry(draft_tree.entry.as_deref(), tree)?;
        let mut bonds = self.bonds;
        if let Some(parent) = spawned_from {
            bonds.insert(0, Bond::new(BondRelation::SpawnedFrom, parent));
        }
        Ok(SporeCore {
            cmn: SchemaType::Spore.core_type().to_owned(),
            id: self.id,
            name: self.name,
            version: self.version,
            domain: domain.clone(),
            key: key.clone(),
            synopsis: self.synopsis,
            intent: self.intent,
            license: self.license,
            mutations: self.mutations,
            size_bytes: tree.size_bytes(),
            updated_at_epoch_ms,
            bonds,
            tree: SporeTree {
                algorithm: tree.algorithm().to_owned(),
                hash: tree.hash().clone(),
                entry: draft_tree.entry,
                media_type: draft_tree.media_type,
                extra: draft_tree.extra,
            },
            extra: self.extra,
        })
    }
}
