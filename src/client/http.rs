use std::fmt;

use reqwest::header::{AUTHORIZATION, HeaderValue, LOCATION};
use serde_json::Value;

use crate::error::{Error, ErrorCode, Result, error, fail};
use crate::json::parse_json;
use crate::uri::{HiddenNetwork, check_transport_url};

/// Default size limit of a JSON document (64 MiB).
pub const DEFAULT_DOCUMENT_BYTES: u64 = 64 * 1024 * 1024;

const MAX_REDIRECTS: usize = 5;

/// An `Authorization` header value. It is never shown.
#[derive(Clone, PartialEq, Eq)]
pub struct Credential(HeaderValue);

impl Credential {
    pub fn bearer(token: &str) -> Result<Self> {
        let mut value = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| {
            error!(
                CredentialInvalid,
                "token has characters that a header cannot carry"
            )
        })?;
        value.set_sensitive(true);
        Ok(Self(value))
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credential(***)")
    }
}

/// Settings of an [`HttpClient`].
#[derive(Debug, Clone, Default)]
pub struct HttpClientBuilder {
    #[cfg(not(target_arch = "wasm32"))]
    native: native::Settings,
}

/// An HTTP client that only requests what the transport policy allows.
#[derive(Debug, Clone)]
pub struct HttpClient {
    inner: reqwest::Client,
    #[cfg(not(target_arch = "wasm32"))]
    settings: std::sync::Arc<native::Settings>,
}

/// Which URLs a request may use.
#[derive(Clone, Copy)]
pub(super) enum Reach {
    /// The transport policy of the specification.
    Network,
    /// Also this machine, for a service that the user configured.
    #[cfg(feature = "client-synapse")]
    NetworkOrLoopback,
}

fn check_url(url: &str, reach: Reach) -> Result<url::Url> {
    match reach {
        Reach::Network => {}
        #[cfg(feature = "client-synapse")]
        Reach::NetworkOrLoopback => {
            let parsed = url::Url::parse(url).map_err(|e| error!(InvalidUrl, "{e}"))?;
            let loopback = match parsed.host() {
                Some(url::Host::Ipv4(address)) => address.is_loopback(),
                Some(url::Host::Ipv6(address)) => address.is_loopback(),
                _ => false,
            };
            let plain = parsed.username().is_empty() && parsed.password().is_none();
            if loopback && plain && matches!(parsed.scheme(), "http" | "https") {
                return Ok(parsed);
            }
        }
    }
    check_transport_url(url)
}

fn status_code(status: u16) -> ErrorCode {
    match status {
        401 => ErrorCode::HttpAuthenticationRequired,
        402 => ErrorCode::HttpPaymentRequired,
        403 => ErrorCode::HttpForbidden,
        404 | 410 => ErrorCode::HttpNotFound,
        429 => ErrorCode::HttpRateLimited,
        _ => ErrorCode::HttpStatus,
    }
}

/// URL without its query, which may hold a signature or token.
fn printable(url: &url::Url) -> String {
    let mut url = url.clone();
    url.set_query(None);
    url.set_fragment(None);
    url.into()
}

fn request_error(url: &url::Url, error: &reqwest::Error) -> Error {
    // The library's message repeats the full URL, so only its cause is used.
    let mut cause: &dyn std::error::Error = error;
    while let Some(next) = cause.source() {
        cause = next;
    }
    let reason = if error.is_timeout() {
        "timed out".to_owned()
    } else if std::ptr::addr_eq(cause, error) {
        "request failed".to_owned()
    } else {
        cause.to_string()
    };
    error!(HttpRequestFailed, "{}: {reason}", printable(url))
}

/// The code and message of an AFDATA error envelope, without control characters.
#[cfg(feature = "client-synapse")]
async fn error_reason(response: reqwest::Response, url: &str) -> String {
    let response = HttpResponse {
        url: url.to_owned(),
        inner: response,
    };
    let Ok(body) = response.json(64 * 1024).await else {
        return String::new();
    };
    let text = |pointer| body.pointer(pointer).and_then(Value::as_str);
    match (text("/error/code"), text("/error/message")) {
        (Some(code), Some(message)) => format!(" ({code}: {message})")
            .chars()
            .filter(|c| !c.is_control())
            .collect(),
        _ => String::new(),
    }
}

impl HttpClient {
    pub fn builder() -> HttpClientBuilder {
        HttpClientBuilder::default()
    }

    /// Request a URL. The credential is dropped when a redirect leaves the origin.
    pub async fn get(&self, url: &str, credential: Option<&Credential>) -> Result<HttpResponse> {
        self.send(url, credential, Reach::Network, None).await
    }

    pub(super) async fn send(
        &self,
        url: &str,
        credential: Option<&Credential>,
        reach: Reach,
        json_body: Option<&Value>,
    ) -> Result<HttpResponse> {
        let mut url = check_url(url, reach)?;
        let origin = url.origin();
        for _ in 0..=MAX_REDIRECTS {
            self.check_reachable(&url)?;
            let mut request = match json_body {
                Some(body) => self.inner.post(url.clone()).json(body),
                None => self.inner.get(url.clone()),
            };
            if let Some(Credential(value)) = credential
                && url.origin() == origin
            {
                request = request.header(AUTHORIZATION, value.clone());
            }
            let response = request.send().await.map_err(|e| request_error(&url, &e))?;
            let status = response.status().as_u16();
            if response.status().is_success() {
                return Ok(HttpResponse {
                    url: printable(&url),
                    inner: response,
                });
            }
            // A body must not be sent on to a host that the caller did not choose.
            if matches!(status, 301 | 302 | 303 | 307 | 308) && json_body.is_none() {
                let target = response
                    .headers()
                    .get(LOCATION)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|target| url.join(target).ok())
                    .ok_or_else(|| {
                        error!(HttpStatus, "{}: redirect without target", printable(&url))
                            .with_http_status(status)
                    })?;
                url = check_url(target.as_str(), reach).map_err(|e| e.context("redirect"))?;
                continue;
            }
            let url = printable(&url);
            let reason = match reach {
                Reach::Network => String::new(),
                #[cfg(feature = "client-synapse")]
                Reach::NetworkOrLoopback => error_reason(response, &url).await,
            };
            return Err(
                Error::new(status_code(status), format!("{url}: HTTP {status}{reason}"))
                    .with_http_status(status),
            );
        }
        fail!(HttpStatus, "{}: too many redirects", printable(&url))
    }

    /// Fail before any name is resolved if the host needs a proxy that is not set.
    fn check_reachable(&self, url: &url::Url) -> Result<()> {
        let host = url.host_str().unwrap_or_default();
        let Some(network) = HiddenNetwork::of_host(host) else {
            return Ok(());
        };
        #[cfg(not(target_arch = "wasm32"))]
        if self.settings.reaches(network, host) {
            return Ok(());
        }
        fail!(
            HttpNetworkUnavailable,
            "{host} needs a proxy for .{}, and none is configured",
            network.as_str()
        )
    }
}

/// A successful response whose body has not been read.
pub struct HttpResponse {
    url: String,
    inner: reqwest::Response,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

impl HttpResponse {
    /// Where the response came from, without a query.
    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn content_length(&self) -> Option<u64> {
        self.inner.content_length()
    }

    /// Pass the body to `on_chunk` as it arrives, and stop beyond `max_bytes`.
    pub async fn read(
        self,
        max_bytes: u64,
        mut on_chunk: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<u64> {
        let Self { url, inner } = self;
        let mut received: u64 = inner.content_length().unwrap_or(0);
        let check = |received: u64| {
            if received > max_bytes {
                fail!(
                    ResponseTooLarge,
                    "{url}: body is larger than {max_bytes} bytes"
                );
            }
            Ok(())
        };
        check(received)?;
        received = 0;
        let failed = |e: reqwest::Error| error!(HttpRequestFailed, "{url}: {}", e.without_url());

        #[cfg(not(target_arch = "wasm32"))]
        {
            let mut inner = inner;
            while let Some(chunk) = inner.chunk().await.map_err(failed)? {
                received = received.saturating_add(chunk.len() as u64);
                check(received)?;
                on_chunk(&chunk)?;
            }
        }
        // Browsers hand over the body in one piece.
        #[cfg(target_arch = "wasm32")]
        {
            let body = inner.bytes().await.map_err(failed)?;
            received += body.len() as u64;
            check(received)?;
            on_chunk(&body)?;
        }
        Ok(received)
    }

    pub async fn bytes(self, max_bytes: u64) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        self.read(max_bytes, |chunk| {
            body.extend_from_slice(chunk);
            Ok(())
        })
        .await?;
        Ok(body)
    }

    /// Read a JSON document, rejecting duplicate keys and unsafe integers.
    pub async fn json(self, max_bytes: u64) -> Result<Value> {
        let url = self.url.clone();
        parse_json(&self.bytes(max_bytes).await?).map_err(|e| e.context(url))
    }
}

#[cfg(target_arch = "wasm32")]
impl HttpClientBuilder {
    pub fn build(self) -> Result<HttpClient> {
        Ok(HttpClient {
            inner: reqwest::Client::new(),
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::net::{SocketAddr, ToSocketAddrs};
    use std::sync::Arc;
    use std::time::Duration;

    use reqwest::dns::{Addrs, Name, Resolve, Resolving};

    use super::{HttpClient, HttpClientBuilder};
    use crate::error::{Result, error};
    use crate::uri::{HiddenNetwork, is_public_ip};

    #[derive(Debug, Clone, Default)]
    pub(super) struct Settings {
        timeout: Option<Duration>,
        read_timeout: Option<Duration>,
        proxy: Option<url::Url>,
        onion_proxy: Option<url::Url>,
        i2p_proxy: Option<url::Url>,
        addresses: Vec<(String, SocketAddr)>,
    }

    impl Settings {
        fn proxy_for(&self, network: HiddenNetwork) -> Option<&url::Url> {
            match network {
                HiddenNetwork::Onion => self.onion_proxy.as_ref(),
                HiddenNetwork::I2p => self.i2p_proxy.as_ref(),
            }
        }

        pub(super) fn reaches(&self, network: HiddenNetwork, host: &str) -> bool {
            self.proxy_for(network).is_some() || self.addresses.iter().any(|(name, _)| name == host)
        }
    }

    fn proxy_url(text: &str) -> Result<url::Url> {
        let url = url::Url::parse(text).map_err(|e| error!(InvalidUrl, "proxy URL: {e}"))?;
        // `socks5` would resolve the name locally; the proxy has to do it.
        if !matches!(url.scheme(), "socks5h" | "http" | "https") {
            return Err(error!(
                InvalidUrl,
                "proxy URL must use socks5h, http, or https"
            ));
        }
        Ok(url)
    }

    impl HttpClientBuilder {
        /// Limit for a whole request, including its body.
        pub fn timeout(mut self, timeout: Duration) -> Self {
            self.native.timeout = Some(timeout);
            self
        }

        /// Limit for each wait on the server. Use this for large downloads.
        pub fn read_timeout(mut self, timeout: Duration) -> Self {
            self.native.read_timeout = Some(timeout);
            self
        }

        /// Proxy for hosts on the public internet.
        pub fn proxy(mut self, url: &str) -> Result<Self> {
            self.native.proxy = Some(proxy_url(url)?);
            Ok(self)
        }

        pub fn onion_proxy(mut self, url: &str) -> Result<Self> {
            self.native.onion_proxy = Some(proxy_url(url)?);
            Ok(self)
        }

        pub fn i2p_proxy(mut self, url: &str) -> Result<Self> {
            self.native.i2p_proxy = Some(proxy_url(url)?);
            Ok(self)
        }

        /// Connect to a fixed address for one host name, without resolving it. This is
        /// for a local gateway or a test server; the address may be private.
        pub fn resolve(mut self, host: &str, address: SocketAddr) -> Self {
            self.native.addresses.push((host.to_owned(), address));
            self
        }

        pub fn build(self) -> Result<HttpClient> {
            let settings = Arc::new(self.native);
            let mut builder = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .dns_resolver(Arc::new(PublicResolver))
                .connect_timeout(Duration::from_secs(10));
            if let Some(timeout) = settings.timeout {
                builder = builder.timeout(timeout);
            }
            if let Some(timeout) = settings.read_timeout {
                builder = builder.read_timeout(timeout);
            }
            for (host, address) in &settings.addresses {
                builder = builder.resolve(host, *address);
            }
            let choose = Arc::clone(&settings);
            // Setting a proxy also turns off proxies from the environment, which know
            // nothing about hidden networks.
            builder = builder.proxy(reqwest::Proxy::custom(move |url| {
                let host = url.host_str().unwrap_or_default();
                if choose.addresses.iter().any(|(name, _)| name == host) || is_loopback(url) {
                    return None;
                }
                match HiddenNetwork::of_host(host) {
                    Some(network) => choose.proxy_for(network).cloned(),
                    None => choose.proxy.clone(),
                }
            }));
            Ok(HttpClient {
                inner: builder
                    .build()
                    .map_err(|e| error!(HttpRequestFailed, "cannot create HTTP client: {e}"))?,
                settings,
            })
        }
    }

    fn is_loopback(url: &url::Url) -> bool {
        match url.host() {
            Some(url::Host::Ipv4(address)) => address.is_loopback(),
            Some(url::Host::Ipv6(address)) => address.is_loopback(),
            _ => false,
        }
    }

    /// System DNS without hidden networks and without private addresses.
    #[derive(Debug)]
    struct PublicResolver;

    impl Resolve for PublicResolver {
        fn resolve(&self, name: Name) -> Resolving {
            let host = name.as_str().to_owned();
            Box::pin(async move {
                if HiddenNetwork::of_host(&host).is_some() {
                    return Err(format!("{host} must not be looked up in public DNS").into());
                }
                let addresses = tokio::task::spawn_blocking(move || {
                    (host.as_str(), 0)
                        .to_socket_addrs()
                        .map(Iterator::collect::<Vec<SocketAddr>>)
                })
                .await??;
                let public: Vec<SocketAddr> = addresses
                    .into_iter()
                    .filter(|address| is_public_ip(address.ip()))
                    .collect();
                if public.is_empty() {
                    return Err("name resolves to no public address".into());
                }
                Ok(Box::new(public.into_iter()) as Addrs)
            })
        }
    }
}
