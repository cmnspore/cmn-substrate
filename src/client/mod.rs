//! HTTP transport for CMN documents and content.
//!
//! Every request, and every redirect, is checked against the URL policy of the
//! specification. Documents are returned only after the checks that need no other
//! document. No type of the underlying HTTP library appears in this API.

mod domain;
mod http;
#[cfg(feature = "client-synapse")]
pub mod synapse;

pub use domain::{
    PinnedDomain, fetch_capsule, fetch_domain, fetch_tree_listing, open_archive, open_blob,
};
pub use http::{Credential, DEFAULT_DOCUMENT_BYTES, HttpClient, HttpClientBuilder, HttpResponse};
