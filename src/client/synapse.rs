//! Client of a Synapse node.
//!
//! A node is an index, not an authority. Documents are returned as received and
//! have to be verified like documents from any other source.

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::http::{Credential, DEFAULT_DOCUMENT_BYTES, HttpClient, Reach};
use crate::crypto::Hash;
use crate::error::{Result, error};
use crate::model::{BondDirection, BondEdge, BondRelation, TasteVerdict};
use crate::uri::{CmnUri, Domain};

/// One Synapse node.
#[derive(Debug, Clone)]
pub struct SynapseClient {
    http: HttpClient,
    base_url: String,
    credential: Option<Credential>,
}

/// A spore as an index describes it. Nothing here is verified.
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub struct SporeSummary {
    pub uri: CmnUri,
    pub domain: Domain,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    pub synopsis: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default)]
    pub intent: Vec<String>,
    /// Only in search results.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relevance: Option<f32>,
}

#[derive(Debug, Clone, Default)]
pub struct SearchQuery<'a> {
    pub text: &'a str,
    pub domain: Option<&'a Domain>,
    pub license: Option<&'a str>,
    /// Required bonds: `(relation, target)`.
    pub bonds: &'a [(BondRelation, CmnUri)],
    pub limit: Option<u32>,
}

/// Edges of the bond graph around a spore. Nodes are content hashes.
#[derive(Debug, Clone, Deserialize)]
pub struct Bonds {
    pub edges: Vec<BondEdge<Hash>>,
    pub truncated: bool,
    /// Descriptions of the spores in the edges that the node knows.
    #[serde(default)]
    pub spores: Vec<SporeSummary>,
}

/// A stored document and the hosts at which the node has seen it.
#[derive(Debug, Clone, Deserialize)]
pub struct StoredDocument {
    /// The signed document, unchanged.
    pub document: Value,
    #[serde(default)]
    pub hosts: Vec<Domain>,
}

/// Verdicts of all tasters about one target.
#[derive(Debug, Clone, Deserialize)]
pub struct TasteReports {
    /// Signed taste reports, unchanged.
    pub tastes: Vec<Value>,
    /// Number of effective verdicts, as the node counts them.
    #[serde(default)]
    pub counts: std::collections::BTreeMap<TasteVerdict, u64>,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub struct PulseReceipt {
    /// `accepted` or `duplicate`.
    pub status: String,
    pub uri: CmnUri,
}

impl SynapseClient {
    /// `base_url` follows the transport policy; a loopback address is also allowed.
    pub fn new(http: HttpClient, base_url: &str, credential: Option<Credential>) -> Self {
        Self {
            http,
            base_url: base_url.trim_end_matches('/').to_owned(),
            credential,
        }
    }

    fn url(&self, path: &[&str], query: &[(&str, String)]) -> Result<String> {
        let mut url =
            url::Url::parse(&self.base_url).map_err(|e| error!(InvalidUrl, "Synapse URL: {e}"))?;
        url.path_segments_mut()
            .map_err(|()| error!(InvalidUrl, "Synapse URL cannot have a path"))?
            .pop_if_empty()
            .push("synapse")
            .extend(path);
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        Ok(url.into())
    }

    async fn request<T: DeserializeOwned>(&self, url: &str, body: Option<&Value>) -> Result<T> {
        #[derive(Deserialize)]
        struct Envelope<T> {
            result: T,
        }
        let response = self
            .http
            .send(
                url,
                self.credential.as_ref(),
                Reach::NetworkOrLoopback,
                body,
            )
            .await
            .map_err(|e| e.context("Synapse"))?;
        let value = response.json(DEFAULT_DOCUMENT_BYTES).await?;
        Envelope::<T>::deserialize(value)
            .map(|envelope| envelope.result)
            .map_err(|e| error!(SchemaInvalid, "unexpected Synapse response: {e}"))
    }

    pub async fn search(&self, query: &SearchQuery<'_>) -> Result<Vec<SporeSummary>> {
        #[derive(Deserialize)]
        struct Found {
            spores: Vec<SporeSummary>,
        }
        let mut pairs = vec![("q", query.text.to_owned())];
        pairs.extend(query.limit.map(|limit| ("limit", limit.to_string())));
        pairs.extend(query.domain.map(|domain| ("domain", domain.to_string())));
        pairs.extend(query.license.map(|license| ("license", license.to_owned())));
        for (relation, uri) in query.bonds {
            pairs.push(("bond", format!("{relation}:{uri}")));
        }
        self.request::<Found>(&self.url(&["search"], &pairs)?, None)
            .await
            .map(|found| found.spores)
    }

    pub async fn bonds(
        &self,
        spore: &Hash,
        direction: BondDirection,
        relations: &[BondRelation],
        max_depth: u32,
    ) -> Result<Bonds> {
        let direction = match direction {
            BondDirection::Outbound => "outbound",
            BondDirection::Inbound => "inbound",
        };
        let mut pairs = vec![
            ("direction", direction.to_owned()),
            ("max_depth", max_depth.to_string()),
        ];
        pairs.extend(relations.iter().map(|r| ("relation", r.to_string())));
        self.request(&self.url(&["spore", spore, "bonds"], &pairs)?, None)
            .await
    }

    pub async fn domain_entry(&self, domain: &Domain) -> Result<StoredDocument> {
        self.request(&self.url(&["cmn", domain], &[])?, None).await
    }

    pub async fn spore(&self, hash: &Hash) -> Result<StoredDocument> {
        self.request(&self.url(&["spore", hash], &[])?, None).await
    }

    pub async fn mycelium(&self, hash: &Hash) -> Result<StoredDocument> {
        self.request(&self.url(&["mycelium", hash], &[])?, None)
            .await
    }

    pub async fn taste(&self, hash: &Hash) -> Result<StoredDocument> {
        self.request(&self.url(&["taste", hash], &[])?, None).await
    }

    /// Taste reports about a spore.
    pub async fn spore_tastes(&self, spore: &Hash) -> Result<TasteReports> {
        self.request(&self.url(&["spore", spore, "tastes"], &[])?, None)
            .await
    }

    /// What the node says about itself, from `/health` next to the API.
    pub async fn health(&self) -> Result<Value> {
        let url = format!("{}/health", self.base_url.trim_end_matches('/'));
        self.request(&url, None).await
    }

    /// Notify the node of a signed document.
    pub async fn pulse(&self, document: &Value) -> Result<PulseReceipt> {
        self.request(&self.url(&["pulse"], &[])?, Some(document))
            .await
    }
}
