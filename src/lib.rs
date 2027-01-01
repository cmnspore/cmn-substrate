//! Shared library of the Content Mycelial Network (CMN).
//!
//! Documents, signatures, the content tree, and the rules that connect them, as used
//! by Hypha (client) and Synapse (indexer).
//!
//! The core does no I/O and reads no clock, so it also runs in WebAssembly. Archives
//! and HTTP are optional features.

#[cfg(any(feature = "archive-ruzstd", feature = "archive-zstd"))]
pub mod archive;
#[cfg(feature = "client")]
pub mod client;
pub mod crypto;
pub mod error;
pub mod json;
pub mod local_name;
pub mod model;
pub mod schemas;
pub mod tree;
pub mod uri;

pub use crypto::{Ed25519Signer, Hash, Key, MlDsa87Signer, Signature, Signer};
pub use error::{Error, ErrorCode, Result};
pub use json::{canonical_json, parse_json};
pub use model::*;
pub use schemas::SchemaType;
pub use tree::{Blob, BlobHasher, FileMode, Tree, TreeBuilder, TreeFile, TreeListing};
pub use uri::{CmnUri, CmnUriKind, Domain, check_transport_url};

/// Check a declared time against the present, allowing for clocks that differ.
pub fn check_not_in_future(
    declared_epoch_ms: u64,
    now_epoch_ms: u64,
    max_skew_ms: u64,
) -> Result<()> {
    let ahead = declared_epoch_ms.saturating_sub(now_epoch_ms);
    if ahead > max_skew_ms {
        error::fail!(
            TimestampInFuture,
            "declared time is {ahead} ms ahead (tolerance {max_skew_ms} ms)"
        );
    }
    Ok(())
}
