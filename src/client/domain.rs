use std::future::Future;

use super::http::{Credential, DEFAULT_DOCUMENT_BYTES, HttpClient, HttpResponse};
use crate::crypto::Hash;
use crate::error::{Error, ErrorCode, Result, error};
use crate::model::{
    CheckedCapsule, Core, DomainCore, DomainStatePin, PinTransition, VerifiedDomain,
};
use crate::tree::TreeListing;
use crate::uri::{CmnUri, CmnUriKind, Domain};

/// `cmn.json` documents are small.
const MAX_ENTRY_BYTES: u64 = 1024 * 1024;

/// A domain entry that was fetched, verified, and compared with the pin.
#[derive(Debug, Clone)]
pub struct PinnedDomain {
    pub domain: VerifiedDomain,
    /// The pin to store.
    pub pin: DomainStatePin,
    pub transition: PinTransition,
}

/// Fetch a domain's `cmn.json`, verify it, and check it against the stored pin.
pub async fn fetch_domain(
    client: &HttpClient,
    domain: &Domain,
    pinned: Option<&DomainStatePin>,
    max_serial_jump: u64,
) -> Result<PinnedDomain> {
    let raw = client
        .get(&domain.entry_url(), None)
        .await?
        .json(MAX_ENTRY_BYTES)
        .await?;
    let domain = VerifiedDomain::verify(raw, domain)?;
    let (pin, transition) = DomainStatePin::advance(pinned, &domain, max_serial_jump)?;
    Ok(PinnedDomain {
        domain,
        pin,
        transition,
    })
}

/// Try mirrors in order. If all fail, report the most useful error.
async fn first_of<T, F: Future<Output = Result<T>>>(
    urls: Vec<String>,
    mut fetch: impl FnMut(String) -> F,
) -> Result<T> {
    let mut reported: Option<Error> = None;
    for url in urls {
        match fetch(url).await {
            Ok(value) => return Ok(value),
            Err(error) => {
                let asks_for_access = matches!(
                    error.code(),
                    ErrorCode::HttpAuthenticationRequired
                        | ErrorCode::HttpPaymentRequired
                        | ErrorCode::HttpForbidden
                );
                if reported.is_none() || asks_for_access {
                    reported = Some(error);
                }
            }
        }
    }
    Err(reported.unwrap_or_else(|| error!(EndpointMissing, "no URL to fetch")))
}

/// Send the credential of a domain only to the origins of its endpoints.
fn scoped<'a>(
    host: &DomainCore,
    url: &str,
    credential: Option<&'a Credential>,
) -> Option<&'a Credential> {
    let origin = url::Url::parse(url).ok()?.origin();
    credential.filter(|_| host.endpoint_origins().contains(&origin))
}

async fn open(
    client: &HttpClient,
    host: &DomainCore,
    urls: Vec<String>,
    credential: Option<&Credential>,
) -> Result<HttpResponse> {
    first_of(urls, |url| async move {
        client.get(&url, scoped(host, &url, credential)).await
    })
    .await
}

/// Fetch the capsule a URI names from the host that the URI names, and check it.
///
/// Keys still have to be confirmed; see [`CheckedCapsule::confirm`].
pub async fn fetch_capsule<C: Core>(
    client: &HttpClient,
    host: &DomainCore,
    uri: &CmnUri,
    credential: Option<&Credential>,
) -> Result<CheckedCapsule<C>> {
    let hash = uri.require(C::URI_KIND)?;
    if host.domain != *uri.domain() {
        return Err(error!(
            DomainMismatch,
            "{uri} is not hosted by {}", host.domain
        ));
    }
    let urls = match C::URI_KIND {
        CmnUriKind::Mycelium => host.mycelium_urls(hash)?,
        CmnUriKind::Taste => host.taste_urls(hash)?,
        CmnUriKind::Spore | CmnUriKind::Domain => host.spore_urls(hash)?,
    };
    first_of(urls, |url| async move {
        let raw = client
            .get(&url, scoped(host, &url, credential))
            .await?
            .json(DEFAULT_DOCUMENT_BYTES)
            .await?;
        CheckedCapsule::check(raw, Some(uri))
    })
    .await
}

/// Fetch the file listing of a spore. Rebuild it and compare it with the signed core
/// before using it.
pub async fn fetch_tree_listing(
    client: &HttpClient,
    host: &DomainCore,
    spore_hash: &Hash,
    credential: Option<&Credential>,
) -> Result<TreeListing> {
    first_of(host.tree_urls(spore_hash)?, |url| async move {
        let raw = client
            .get(&url, scoped(host, &url, credential))
            .await?
            .json(DEFAULT_DOCUMENT_BYTES)
            .await?;
        TreeListing::from_value(&raw)
    })
    .await
}

/// Open the archive of a spore. The body is not verified.
pub async fn open_archive(
    client: &HttpClient,
    host: &DomainCore,
    spore_hash: &Hash,
    credential: Option<&Credential>,
) -> Result<HttpResponse> {
    open(client, host, host.archive_urls(spore_hash)?, credential).await
}

/// Open one file by the hash of its bytes. The body is not verified.
pub async fn open_blob(
    client: &HttpClient,
    host: &DomainCore,
    blob_hash: &Hash,
    credential: Option<&Credential>,
) -> Result<HttpResponse> {
    open(client, host, host.blob_urls(blob_hash)?, credential).await
}
