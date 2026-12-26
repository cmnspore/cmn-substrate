//! `cmn.json`: a domain's key, its former keys, and its endpoints.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::{CheckedCapsule, Core, KeyEvidence, Signed};
use crate::crypto::{AlgorithmClass, Hash, Key, Signature, Signer, algorithm};
use crate::error::{Result, error, fail};
use crate::schemas::SchemaType;
use crate::uri::{Domain, check_transport_url};

pub const KEY_ROTATION_PURPOSE: &str = "cmn-key-rotation-v1";

/// The `cmn.json` document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CmnEntry {
    #[serde(rename = "$schema")]
    pub schema: String,
    pub core: DomainCore,
    pub core_signature: Signature,
}

/// The signed state of one domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainCore {
    pub cmn: String,
    pub domain: Domain,
    pub serial: u64,
    pub key: Key,
    pub history: Vec<KeyHistoryEntry>,
    pub endpoints: Vec<Endpoint>,
    /// Fields that this version does not know, kept when the entry is rewritten.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// A former key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum KeyHistoryEntry {
    /// Replaced in a normal rotation, authorized by the old key.
    Retired {
        key: Key,
        retired_at_epoch_ms: u64,
        replaced_by: Key,
        effective_serial: u64,
        rotation_signature: Signature,
    },
    /// Compromised. Confirms nothing, whatever time the content declares.
    Revoked {
        key: Key,
        retired_at_epoch_ms: u64,
        revoked_at_epoch_ms: u64,
    },
}

impl KeyHistoryEntry {
    /// Retire the signer's key in favor of a successor.
    pub fn retire(
        domain: &Domain,
        old: &impl Signer,
        new: &Key,
        effective_serial: u64,
        retired_at_epoch_ms: u64,
    ) -> Result<Self> {
        let statement = rotation_statement(
            domain,
            old.key(),
            new,
            effective_serial,
            retired_at_epoch_ms,
        );
        Ok(Self::Retired {
            key: old.key().clone(),
            retired_at_epoch_ms,
            replaced_by: new.clone(),
            effective_serial,
            rotation_signature: old.sign_json(&statement)?,
        })
    }

    pub fn key(&self) -> &Key {
        match self {
            Self::Retired { key, .. } | Self::Revoked { key, .. } => key,
        }
    }
}

fn rotation_statement(
    domain: &Domain,
    from: &Key,
    to: &Key,
    effective_serial: u64,
    retired_at_epoch_ms: u64,
) -> Value {
    json!({
        "purpose": KEY_ROTATION_PURPOSE,
        "domain": domain,
        "from": from,
        "to": to,
        "effective_serial": effective_serial,
        "retired_at_epoch_ms": retired_at_epoch_ms,
    })
}

/// A typed endpoint. Clients ignore types they do not know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Endpoint {
    Mycelium {
        url: String,
        /// Hash of the current mycelium.
        hash: Hash,
    },
    Spore {
        url: String,
    },
    Archive {
        url: String,
        format: String,
    },
    Tree {
        url: String,
        blob_url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path_url: Option<String>,
    },
    Taste {
        url: String,
    },
    #[serde(untagged)]
    Other(Map<String, Value>),
}

/// Replace one placeholder in an endpoint URL and check the result.
fn resolve(template: &str, parts: &[(&str, &str)]) -> Result<String> {
    let url = parts
        .iter()
        .fold(template.to_owned(), |url, (name, value)| {
            url.replace(name, value)
        });
    check_transport_url(&url)?;
    Ok(url)
}

fn encode_path(path: &str) -> String {
    let mut encoded = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte) {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

impl DomainCore {
    pub fn new(domain: Domain, key: Key) -> Self {
        Self {
            cmn: SchemaType::Cmn.core_type().to_owned(),
            domain,
            serial: 1,
            key,
            history: Vec::new(),
            endpoints: Vec::new(),
            extra: Map::new(),
        }
    }

    /// The endpoints that `hypha`-style static sites serve below one base URL.
    pub fn standard_endpoints(base_url: &str, mycelium: Hash) -> Vec<Endpoint> {
        let base = base_url.trim_end_matches('/');
        vec![
            Endpoint::Mycelium {
                url: format!("{base}/cmn/mycelium/{{hash}}.json"),
                hash: mycelium,
            },
            Endpoint::Spore {
                url: format!("{base}/cmn/spore/{{hash}}.json"),
            },
            Endpoint::Archive {
                url: format!("{base}/cmn/archive/{{hash}}.tar.zst"),
                format: "tar+zstd".to_owned(),
            },
            Endpoint::Tree {
                url: format!("{base}/cmn/tree/{{hash}}.json"),
                blob_url: format!("{base}/cmn/blob/{{blob_hash}}"),
                path_url: None,
            },
            Endpoint::Taste {
                url: format!("{base}/cmn/taste/{{hash}}.json"),
            },
        ]
    }

    /// Hash of the current mycelium, if the domain has one.
    pub fn mycelium_hash(&self) -> Option<&Hash> {
        self.endpoints.iter().find_map(|endpoint| match endpoint {
            Endpoint::Mycelium { hash, .. } => Some(hash),
            _ => None,
        })
    }

    fn urls<'a>(
        &'a self,
        kind: &str,
        pick: impl Fn(&'a Endpoint) -> Option<Result<String>>,
    ) -> Result<Vec<String>> {
        let urls: Vec<String> = self
            .endpoints
            .iter()
            .filter_map(pick)
            .collect::<Result<_>>()?;
        if urls.is_empty() {
            fail!(EndpointMissing, "{} has no {kind} endpoint", self.domain);
        }
        Ok(urls)
    }

    /// URLs of a mycelium, in the order in which to try them.
    pub fn mycelium_urls(&self, hash: &Hash) -> Result<Vec<String>> {
        self.urls("mycelium", |endpoint| match endpoint {
            Endpoint::Mycelium { url, .. } => Some(resolve(url, &[("{hash}", hash)])),
            _ => None,
        })
    }

    pub fn spore_urls(&self, hash: &Hash) -> Result<Vec<String>> {
        self.urls("spore", |endpoint| match endpoint {
            Endpoint::Spore { url } => Some(resolve(url, &[("{hash}", hash)])),
            _ => None,
        })
    }

    pub fn taste_urls(&self, hash: &Hash) -> Result<Vec<String>> {
        self.urls("taste", |endpoint| match endpoint {
            Endpoint::Taste { url } => Some(resolve(url, &[("{hash}", hash)])),
            _ => None,
        })
    }

    /// Archive URLs whose format this library accepts. `hash` is the spore URI hash.
    pub fn archive_urls(&self, hash: &Hash) -> Result<Vec<String>> {
        self.urls("supported archive", |endpoint| match endpoint {
            Endpoint::Archive { url, format }
                if algorithm(AlgorithmClass::Archive, format).is_ok() =>
            {
                Some(resolve(url, &[("{hash}", hash)]))
            }
            _ => None,
        })
    }

    /// Tree listing URLs. `hash` is the spore URI hash.
    pub fn tree_urls(&self, hash: &Hash) -> Result<Vec<String>> {
        self.urls("tree", |endpoint| match endpoint {
            Endpoint::Tree { url, .. } => Some(resolve(url, &[("{hash}", hash)])),
            _ => None,
        })
    }

    /// URLs of one file by the hash of its bytes.
    pub fn blob_urls(&self, blob_hash: &Hash) -> Result<Vec<String>> {
        self.urls("tree", |endpoint| match endpoint {
            Endpoint::Tree { blob_url, .. } => {
                Some(resolve(blob_url, &[("{blob_hash}", blob_hash)]))
            }
            _ => None,
        })
    }

    /// URLs of one file by its path in a spore.
    pub fn path_urls(&self, hash: &Hash, path: &str) -> Result<Vec<String>> {
        let path = encode_path(path);
        self.urls("tree path", |endpoint| match endpoint {
            Endpoint::Tree {
                path_url: Some(url),
                ..
            } => Some(resolve(url, &[("{hash}", hash), ("{path}", &path)])),
            _ => None,
        })
    }

    /// Hosts that serve this domain's objects. A credential for the domain may be
    /// sent to these hosts only.
    pub fn endpoint_origins(&self) -> HashSet<url::Origin> {
        let mut origins = HashSet::new();
        for endpoint in &self.endpoints {
            let urls: Vec<&String> = match endpoint {
                Endpoint::Mycelium { url, .. }
                | Endpoint::Spore { url }
                | Endpoint::Archive { url, .. }
                | Endpoint::Taste { url } => vec![url],
                Endpoint::Tree {
                    url,
                    blob_url,
                    path_url,
                } => [url, blob_url].into_iter().chain(path_url).collect(),
                Endpoint::Other(_) => vec![],
            };
            origins.extend(
                urls.into_iter()
                    .filter_map(|url| check_transport_url(url).ok())
                    .map(|url| url.origin()),
            );
        }
        origins
    }

    fn check_history(&self) -> Result<()> {
        let mut seen = HashSet::from([&self.key]);
        for entry in &self.history {
            if !seen.insert(entry.key()) {
                fail!(
                    KeyHistoryInvalid,
                    "key {} appears more than once",
                    entry.key()
                );
            }
            let KeyHistoryEntry::Retired {
                key,
                retired_at_epoch_ms,
                replaced_by,
                effective_serial,
                rotation_signature,
            } = entry
            else {
                continue;
            };
            if *effective_serial > self.serial {
                fail!(
                    KeyHistoryInvalid,
                    "rotation of {key} takes effect at serial {effective_serial}, after the current serial {}",
                    self.serial
                );
            }
            let statement = rotation_statement(
                &self.domain,
                key,
                replaced_by,
                *effective_serial,
                *retired_at_epoch_ms,
            );
            key.verify_json(&statement, rotation_signature)
                .map_err(|e| error!(KeyHistoryInvalid, "rotation of {key}: {}", e.message()))?;
            // Strictly increasing serials also rule out cycles.
            if let Some(KeyHistoryEntry::Retired {
                effective_serial: next,
                ..
            }) = self.history_entry(replaced_by)
                && next <= effective_serial
            {
                fail!(
                    KeyHistoryInvalid,
                    "effective_serial does not increase from {key} to {replaced_by}"
                );
            }
        }
        Ok(())
    }

    fn history_entry(&self, key: &Key) -> Option<&KeyHistoryEntry> {
        self.history.iter().find(|entry| entry.key() == key)
    }

    /// Whether retired entries lead from `pinned` to the current key.
    fn proves_rotation_from(&self, pinned: &Key) -> bool {
        let mut key = pinned;
        for _ in 0..=self.history.len() {
            if *key == self.key {
                return true;
            }
            match self.history_entry(key) {
                Some(KeyHistoryEntry::Retired { replaced_by, .. }) => key = replaced_by,
                _ => return false,
            }
        }
        false
    }
}

impl Signed<CmnEntry> {
    pub fn seal(core: &DomainCore, signer: &impl Signer) -> Result<Self> {
        if core.key != *signer.key() {
            fail!(SigningFailed, "core.key is not the key that signs");
        }
        let raw = json!({
            "$schema": SchemaType::Cmn.url(),
            "core": core,
            "core_signature": signer.sign_json(core)?,
        });
        VerifiedDomain::verify(raw, &core.domain).map(|domain| domain.entry)
    }
}

/// A `cmn.json` whose signature and history are valid for the requested domain.
///
/// Whether it is the *current* state is a separate question; see [`DomainStatePin`].
#[derive(Debug, Clone)]
pub struct VerifiedDomain {
    entry: Signed<CmnEntry>,
}

impl VerifiedDomain {
    pub fn verify(raw: Value, requested: &Domain) -> Result<Self> {
        SchemaType::Cmn.validate(&raw)?;
        let entry = Signed::<CmnEntry>::from_raw(raw)?;
        let core = &entry.core;
        if core.domain != *requested {
            fail!(
                DomainMismatch,
                "requested {requested}, received the entry of {}",
                core.domain
            );
        }
        core.key
            .verify_json(entry.part("/core")?, &entry.core_signature)
            .map_err(|e| e.context("cmn.json core_signature"))?;
        core.check_history()?;
        Ok(Self { entry })
    }

    pub fn entry(&self) -> &Signed<CmnEntry> {
        &self.entry
    }

    pub fn core(&self) -> &DomainCore {
        &self.entry.core
    }

    pub fn domain(&self) -> &Domain {
        &self.entry.core.domain
    }

    pub fn serial(&self) -> u64 {
        self.entry.core.serial
    }

    pub fn key(&self) -> &Key {
        &self.entry.core.key
    }

    /// Evidence for a current or retired key of this domain.
    pub fn key_evidence(&self, key: &Key) -> Result<KeyEvidence> {
        let core = self.core();
        let retired_at = if *key == core.key {
            None
        } else {
            match core.history_entry(key) {
                Some(KeyHistoryEntry::Retired {
                    retired_at_epoch_ms,
                    ..
                }) => Some(*retired_at_epoch_ms),
                Some(KeyHistoryEntry::Revoked { .. }) => {
                    fail!(KeyUntrusted, "{} has revoked key {key}", core.domain)
                }
                None => fail!(KeyUntrusted, "{} does not list key {key}", core.domain),
            }
        };
        Ok(KeyEvidence::confirmed(
            core.domain.clone(),
            key.clone(),
            retired_at,
        ))
    }

    /// Evidence for the key with which this domain, as host, signed a capsule.
    pub fn host_evidence<C: Core>(&self, capsule: &CheckedCapsule<C>) -> Result<KeyEvidence> {
        let core = self.core();
        let retired = core.history.iter().filter_map(|entry| match entry {
            KeyHistoryEntry::Retired { key, .. } => Some(key),
            KeyHistoryEntry::Revoked { .. } => None,
        });
        let key = std::iter::once(&core.key)
            .chain(retired)
            .find(|key| capsule.document().verify_capsule_signature(key).is_ok())
            .ok_or_else(|| {
                error!(
                    SignatureInvalid,
                    "capsule_signature is not from a key of {}", core.domain
                )
            })?;
        self.key_evidence(key)
    }
}

/// Default limit on how far a serial may advance at once.
pub const DEFAULT_MAX_SERIAL_JUMP: u64 = 1000;

/// What a client remembers about a domain, to notice when it is shown an older or
/// different state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainStatePin {
    pub serial: u64,
    /// Hash of the canonical form of `core`.
    pub core_digest: Hash,
    pub key: Key,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinTransition {
    /// There was no pin.
    Pinned,
    Unchanged,
    Advanced,
}

impl DomainStatePin {
    pub fn of(domain: &VerifiedDomain) -> Result<Self> {
        Ok(Self {
            serial: domain.serial(),
            core_digest: Hash::of_json(domain.entry.part("/core")?)?,
            key: domain.key().clone(),
        })
    }

    /// Decide whether a verified entry may follow the pinned state, and return the
    /// pin to store. `pinned` is `None` only if the domain was never seen; a stored
    /// pin that cannot be read is an error of the caller, not `None`.
    pub fn advance(
        pinned: Option<&Self>,
        offered: &VerifiedDomain,
        max_serial_jump: u64,
    ) -> Result<(Self, PinTransition)> {
        let next = Self::of(offered)?;
        let Some(pinned) = pinned else {
            return Ok((next, PinTransition::Pinned));
        };
        let domain = offered.domain();
        if next.serial < pinned.serial {
            fail!(
                DomainStateRollback,
                "{domain} went back from serial {} to {}",
                pinned.serial,
                next.serial
            );
        }
        if next.serial == pinned.serial {
            if next.core_digest != pinned.core_digest {
                fail!(
                    DomainStateEquivocation,
                    "{domain} has two different states with serial {}",
                    next.serial
                );
            }
            return Ok((next, PinTransition::Unchanged));
        }
        if next.serial - pinned.serial > max_serial_jump {
            fail!(
                DomainStateJump,
                "{domain} went from serial {} to {}",
                pinned.serial,
                next.serial
            );
        }
        if !offered.core().proves_rotation_from(&pinned.key) {
            fail!(
                DomainKeyRotationUnproven,
                "{domain} changed its key without a proof from {}",
                pinned.key
            );
        }
        Ok((next, PinTransition::Advanced))
    }
}
