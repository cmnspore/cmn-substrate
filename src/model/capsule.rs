//! The signed container shared by spores, mycelia, and taste reports.
//!
//! A capsule from outside goes through these steps, and there is no other way to
//! obtain a [`VerifiedCapsule`]:
//!
//! 1. [`parse_json`](crate::parse_json) reads the bytes.
//! 2. [`CheckedCapsule::check`] does everything that needs no other document:
//!    schema, type, requested URI, URI hash, and the author's signature.
//! 3. [`CheckedCapsule::confirm`] adds the host's signature and trust in both keys.

use std::fmt;
use std::ops::Deref;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{KeyEvidence, KeyTrustClass};
use crate::crypto::{Hash, Key, Signature, Signer};
use crate::error::{Result, error, fail};
use crate::schemas::SchemaType;
use crate::uri::{CmnUri, CmnUriKind, Domain};

/// A parsed value together with the JSON it was parsed from.
///
/// Signatures and hashes are always computed over the JSON, so fields that the
/// parsed type does not know take part in them.
#[derive(Debug, Clone)]
pub struct Signed<T> {
    raw: Value,
    parsed: T,
}

impl<T: DeserializeOwned> Signed<T> {
    pub(crate) fn from_raw(raw: Value) -> Result<Self> {
        let parsed = T::deserialize(&raw).map_err(|e| error!(SchemaInvalid, "{e}"))?;
        Ok(Self { raw, parsed })
    }
}

impl<T> Signed<T> {
    /// The document as it was received or signed.
    pub fn raw(&self) -> &Value {
        &self.raw
    }

    pub fn parsed(&self) -> &T {
        &self.parsed
    }

    pub fn into_raw(self) -> Value {
        self.raw
    }

    pub fn into_parsed(self) -> T {
        self.parsed
    }

    pub(crate) fn part(&self, pointer: &str) -> Result<&Value> {
        self.raw
            .pointer(pointer)
            .ok_or_else(|| error!(SchemaInvalid, "document has no {pointer}"))
    }
}

impl<T> Deref for Signed<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.parsed
    }
}

/// The part of a capsule that its author signs.
pub trait Core: Serialize + DeserializeOwned + Clone + fmt::Debug + Send + Sync + 'static {
    const SCHEMA_TYPE: SchemaType;
    const URI_KIND: CmnUriKind;
    /// Fields beside `core` that the host decides.
    type Hosting: Serialize + DeserializeOwned + Clone + fmt::Debug + Send + Sync + 'static;

    fn domain(&self) -> &Domain;
    fn key(&self) -> &Key;
    /// When the author says the content was made.
    fn declared_at_epoch_ms(&self) -> u64;
    /// Rules that the schema cannot express.
    fn check(&self) -> Result<()> {
        Ok(())
    }
}

/// Hosting fields of capsules that have none.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoHosting {}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct Capsule<C: Core> {
    pub uri: CmnUri,
    pub core: C,
    pub core_signature: Signature,
    #[serde(flatten)]
    pub hosting: C::Hosting,
}

/// A capsule document: `$schema`, `capsule`, and the host's signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct Document<C: Core> {
    #[serde(rename = "$schema")]
    pub schema: String,
    pub capsule: Capsule<C>,
    pub capsule_signature: Signature,
}

impl<C: Core> Document<C> {
    pub fn uri(&self) -> &CmnUri {
        &self.capsule.uri
    }

    pub fn core(&self) -> &C {
        &self.capsule.core
    }

    pub fn hosting(&self) -> &C::Hosting {
        &self.capsule.hosting
    }

    /// Whether the capsule is hosted by a domain other than its author's.
    pub fn is_replicate(&self) -> bool {
        self.capsule.uri.domain() != self.capsule.core.domain()
    }
}

/// `BLAKE3(JCS({core, core_signature}))`, the hash in the URI of every capsule.
fn uri_hash(core: &Value, core_signature: &str) -> Result<Hash> {
    Hash::of_json(&json!({"core": core, "core_signature": core_signature}))
}

fn to_value<T: Serialize>(value: &T) -> Result<Value> {
    serde_json::to_value(value).map_err(|e| error!(SigningFailed, "cannot serialize: {e}"))
}

impl<C: Core> Signed<Document<C>> {
    /// Sign a new core and host it on the author's domain.
    pub fn seal(core: &C, hosting: &C::Hosting, signer: &impl Signer) -> Result<Self> {
        if core.key() != signer.key() {
            fail!(SigningFailed, "core.key is not the key that signs");
        }
        let raw_core = to_value(core)?;
        let core_signature = signer.sign_json(&raw_core)?;
        Self::host(
            core.domain().clone(),
            raw_core,
            &core_signature,
            hosting,
            signer,
        )
    }

    /// Host the same core, unchanged, with other hosting fields or on another domain.
    pub fn rehost(
        &self,
        domain: Domain,
        hosting: &C::Hosting,
        signer: &impl Signer,
    ) -> Result<Self> {
        Self::host(
            domain,
            self.part("/capsule/core")?.clone(),
            &self.capsule.core_signature,
            hosting,
            signer,
        )
    }

    fn host(
        domain: Domain,
        raw_core: Value,
        core_signature: &Signature,
        hosting: &C::Hosting,
        signer: &impl Signer,
    ) -> Result<Self> {
        let hash = uri_hash(&raw_core, core_signature)?;
        let mut capsule = json!({
            "uri": CmnUri::object(domain, C::URI_KIND, hash),
            "core": raw_core,
            "core_signature": core_signature,
        });
        if let (Value::Object(capsule), Value::Object(hosting)) = (&mut capsule, to_value(hosting)?)
        {
            for (name, value) in hosting {
                capsule.entry(name).or_insert(value);
            }
        }
        let capsule_signature = signer.sign_json(&capsule)?;
        let raw = json!({
            "$schema": C::SCHEMA_TYPE.url(),
            "capsule": capsule,
            "capsule_signature": capsule_signature,
        });
        C::SCHEMA_TYPE.validate(&raw)?;
        crate::json::parse_json(raw.to_string().as_bytes())?;
        let document = Self::from_raw(raw)?;
        document.core().check()?;
        Ok(document)
    }

    /// Hash computed from the received core and core signature.
    pub fn computed_hash(&self) -> Result<Hash> {
        uri_hash(self.part("/capsule/core")?, &self.capsule.core_signature)
    }

    /// Check the host's signature over the received capsule.
    pub fn verify_capsule_signature(&self, host_key: &Key) -> Result<()> {
        host_key
            .verify_json(self.part("/capsule")?, &self.capsule_signature)
            .map_err(|e| e.context("capsule_signature"))
    }

    fn verify_core_signature(&self) -> Result<()> {
        self.capsule
            .core
            .key()
            .verify_json(self.part("/capsule/core")?, &self.capsule.core_signature)
            .map_err(|e| e.context("core_signature"))
    }
}

/// A capsule that is consistent in itself. **The author is not yet verified:**
/// anyone can sign a core that names someone else's domain.
#[derive(Debug, Clone)]
pub struct CheckedCapsule<C: Core> {
    document: Signed<Document<C>>,
}

impl<C: Core> CheckedCapsule<C> {
    /// Check a received document, against the URI it was requested by if there is one.
    pub fn check(raw: Value, requested: Option<&CmnUri>) -> Result<Self> {
        if let Some(requested) = requested
            && requested.kind() != C::URI_KIND
        {
            fail!(
                UriMismatch,
                "requested {requested}, received a {} document",
                C::URI_KIND
            );
        }
        C::SCHEMA_TYPE.validate(&raw)?;
        let document = Signed::<Document<C>>::from_raw(raw)?;
        document.core().check()?;

        let uri = document.uri();
        if let Some(requested) = requested
            && requested != uri
        {
            fail!(UriMismatch, "requested {requested}, received {uri}");
        }
        let declared = uri.require(C::URI_KIND)?;
        let computed = document.computed_hash()?;
        if *declared != computed {
            fail!(
                UriHashMismatch,
                "{uri} holds an object whose hash is {computed}"
            );
        }
        document.verify_core_signature()?;
        Ok(Self { document })
    }

    pub fn document(&self) -> &Signed<Document<C>> {
        &self.document
    }

    /// Finish verification with evidence for the author's key and the host's key.
    pub fn confirm(self, author: &KeyEvidence, host: &KeyEvidence) -> Result<VerifiedCapsule<C>> {
        let core = self.document.core();
        author.covers(core.domain(), core.key(), core.declared_at_epoch_ms())?;
        host.covers(
            self.document.uri().domain(),
            host.key(),
            core.declared_at_epoch_ms(),
        )?;
        self.document.verify_capsule_signature(host.key())?;
        Ok(VerifiedCapsule {
            trust: author.class().weaker(host.class()),
            document: self.document,
        })
    }
}

/// A capsule whose signatures, hash, and keys were all verified.
#[derive(Debug, Clone)]
pub struct VerifiedCapsule<C: Core> {
    document: Signed<Document<C>>,
    trust: KeyTrustClass,
}

impl<C: Core> VerifiedCapsule<C> {
    pub fn document(&self) -> &Signed<Document<C>> {
        &self.document
    }

    pub fn into_document(self) -> Signed<Document<C>> {
        self.document
    }

    /// How the keys were confirmed: the weaker of author and host.
    pub fn trust(&self) -> KeyTrustClass {
        self.trust
    }
}

impl<C: Core> Deref for VerifiedCapsule<C> {
    type Target = Document<C>;
    fn deref(&self) -> &Document<C> {
        &self.document
    }
}
