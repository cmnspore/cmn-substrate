use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::Domain;
use crate::crypto::Hash;
use crate::error::{Error, Result, error, fail};

const SCHEME: &str = "cmn://";

/// What a CMN URI names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CmnUriKind {
    Domain,
    Spore,
    Mycelium,
    Taste,
}

impl CmnUriKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Spore => "spore",
            Self::Mycelium => "mycelium",
            Self::Taste => "taste",
        }
    }
}

impl fmt::Display for CmnUriKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A parsed CMN URI.
///
/// The hash is the identity of the object and the domain says who serves it. A
/// valid URI has exactly one spelling, which [`Display`](fmt::Display) returns.
///
/// ```
/// use substrate::{CmnUri, CmnUriKind};
///
/// let hash = substrate::Hash::of(b"example");
/// let uri = CmnUri::parse(&format!("cmn://example.com/{hash}"))?;
/// assert_eq!(uri.kind(), CmnUriKind::Spore);
/// assert_eq!(uri.domain(), "example.com");
/// assert_eq!(uri.hash(), Some(&hash));
/// assert!(CmnUri::parse("cmn://example.com/").is_err());
/// # Ok::<(), substrate::Error>(())
/// ```
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CmnUri {
    domain: Domain,
    /// `None` for a domain URI. The kind in here is never `Domain`.
    object: Option<(CmnUriKind, Hash)>,
}

impl CmnUri {
    pub fn parse(text: &str) -> Result<Self> {
        let rest = text
            .strip_prefix(SCHEME)
            .ok_or_else(|| error!(InvalidScheme, "{text:?} does not start with cmn://"))?;
        let (domain, path) = match rest.split_once('/') {
            Some((domain, path)) => (domain, Some(path)),
            None => (rest, None),
        };
        let domain = Domain::parse(domain)?;
        let Some(path) = path else {
            return Ok(Self {
                domain,
                object: None,
            });
        };
        let (kind, hash) = match path.split_once('/') {
            Some(("mycelium", hash)) => (CmnUriKind::Mycelium, hash),
            Some(("taste", hash)) => (CmnUriKind::Taste, hash),
            None if path == "mycelium" || path == "taste" => {
                fail!(MissingHash, "{text:?} has no hash after /{path}/")
            }
            None => (CmnUriKind::Spore, path),
            Some(_) => fail!(InvalidPath, "{text:?} is not a form of CMN URI"),
        };
        if hash.is_empty() {
            if kind == CmnUriKind::Spore {
                fail!(InvalidPath, "{text:?} ends with a slash");
            }
            fail!(MissingHash, "{text:?} has no hash after /{kind}/");
        }
        if hash.contains('/') {
            fail!(InvalidPath, "{text:?} is not a form of CMN URI");
        }
        Ok(Self {
            domain,
            object: Some((kind, Hash::parse(hash)?)),
        })
    }

    pub fn for_domain(domain: Domain) -> Self {
        Self {
            domain,
            object: None,
        }
    }

    pub fn spore(domain: Domain, hash: Hash) -> Self {
        Self::object(domain, CmnUriKind::Spore, hash)
    }

    pub fn mycelium(domain: Domain, hash: Hash) -> Self {
        Self::object(domain, CmnUriKind::Mycelium, hash)
    }

    pub fn taste(domain: Domain, hash: Hash) -> Self {
        Self::object(domain, CmnUriKind::Taste, hash)
    }

    pub(crate) fn object(domain: Domain, kind: CmnUriKind, hash: Hash) -> Self {
        Self {
            domain,
            object: Some((kind, hash)),
        }
    }

    pub fn kind(&self) -> CmnUriKind {
        self.object
            .as_ref()
            .map_or(CmnUriKind::Domain, |(kind, _)| *kind)
    }

    /// The host that serves the object, which need not be its author.
    pub fn domain(&self) -> &Domain {
        &self.domain
    }

    pub fn hash(&self) -> Option<&Hash> {
        self.object.as_ref().map(|(_, hash)| hash)
    }

    /// The hash, if the URI names an object of this kind; otherwise an error.
    pub fn require(&self, kind: CmnUriKind) -> Result<&Hash> {
        match &self.object {
            Some((actual, hash)) if *actual == kind => Ok(hash),
            _ => Err(error!(
                UriKindMismatch,
                "expected a {kind} URI, got the {} URI {self}",
                self.kind()
            )),
        }
    }

    /// Whether both URIs name the same object, whichever hosts they name.
    pub fn same_object(&self, other: &Self) -> bool {
        match (&self.object, &other.object) {
            (Some(a), Some(b)) => a == b,
            (None, None) => self.domain == other.domain,
            _ => false,
        }
    }

    /// The same object at another host.
    pub fn at(&self, domain: Domain) -> Self {
        Self {
            domain,
            object: self.object.clone(),
        }
    }
}

impl fmt::Display for CmnUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{SCHEME}{}", self.domain)?;
        match &self.object {
            None => Ok(()),
            Some((CmnUriKind::Spore, hash)) => write!(f, "/{hash}"),
            Some((kind, hash)) => write!(f, "/{kind}/{hash}"),
        }
    }
}

impl fmt::Debug for CmnUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

impl FromStr for CmnUri {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self> {
        Self::parse(text)
    }
}

impl Serialize for CmnUri {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for CmnUri {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::parse(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}
