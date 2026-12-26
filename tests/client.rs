//! HTTP policy: what is requested, with which credential, and how failures read.

#![cfg(feature = "client-synapse")]
#![allow(clippy::unwrap_used, clippy::panic)]

use serde_json::json;
use substrate::client::synapse::{SearchQuery, SynapseClient};
use substrate::client::{Credential, HttpClient, fetch_capsule, fetch_domain, open_blob};
use substrate::*;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const HOST: &str = "author.test.onion";
const OTHER: &str = "other.test.onion";

async fn server() -> (MockServer, HttpClient) {
    let server = MockServer::start().await;
    let client = HttpClient::builder()
        .timeout(std::time::Duration::from_secs(5))
        .resolve(HOST, *server.address())
        .resolve(OTHER, *server.address())
        .build()
        .unwrap();
    (server, client)
}

fn signer() -> Ed25519Signer {
    Ed25519Signer::from_seed(&[7; 32]).unwrap()
}

fn domain_core(server: &MockServer) -> DomainCore {
    let mut core = DomainCore::new(Domain::parse(HOST).unwrap(), signer().key().clone());
    let base = format!("http://{HOST}:{}", server.address().port());
    core.endpoints = DomainCore::standard_endpoints(&base, Hash::of(b"mycelium"));
    core
}

async fn mount(server: &MockServer, url_path: &str, response: ResponseTemplate) {
    Mock::given(path(url_path))
        .respond_with(response)
        .mount(server)
        .await;
}

fn ok(body: &serde_json::Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

#[tokio::test]
async fn a_domain_is_fetched_verified_and_pinned() {
    // Port 80 is not available to a test, so the entry URL goes to a fixed address.
    let (server, client) = server().await;
    let core = domain_core(&server);
    let domain = core.domain.clone();
    let first = Signed::<CmnEntry>::seal(&core, &signer()).unwrap();
    mount(&server, "/.well-known/cmn.json", ok(first.raw())).await;
    let fetched = fetch_domain(&client, &domain, None, 1000).await.unwrap();
    assert_eq!(fetched.transition, PinTransition::Pinned);

    server.reset().await;
    let mut forked = core.clone();
    forked.endpoints.clear();
    let forked = Signed::<CmnEntry>::seal(&forked, &signer()).unwrap();
    mount(&server, "/.well-known/cmn.json", ok(forked.raw())).await;
    let error = fetch_domain(&client, &domain, Some(&fetched.pin), 1000)
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::DomainStateEquivocation);
}

#[tokio::test]
async fn a_capsule_must_be_the_one_requested() {
    let (server, client) = server().await;
    let host = domain_core(&server);
    let core = MyceliumCore::new(host.domain.clone(), host.key.clone(), "Author", "");
    let document = Signed::<Mycelium>::seal(&core, &NoHosting {}, &signer()).unwrap();
    let uri = document.uri().clone();
    let served_at = |hash: &str| format!("/cmn/mycelium/{hash}.json");
    mount(&server, &served_at(uri.hash().unwrap()), ok(document.raw())).await;
    let checked = fetch_capsule::<MyceliumCore>(&client, &host, &uri, None)
        .await
        .unwrap();
    assert_eq!(checked.document().uri(), &uri);

    let wrong = CmnUri::mycelium(host.domain.clone(), Hash::of(b"other"));
    mount(
        &server,
        &served_at(wrong.hash().unwrap()),
        ok(document.raw()),
    )
    .await;
    let error = fetch_capsule::<MyceliumCore>(&client, &host, &wrong, None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::UriMismatch);
}

#[tokio::test]
async fn hidden_hosts_need_a_proxy() {
    let client = HttpClient::builder().build().unwrap();
    for url in ["http://unknown.onion/x", "https://unknown.i2p/x"] {
        let error = client.get(url, None).await.unwrap_err();
        assert_eq!(error.code(), ErrorCode::HttpNetworkUnavailable);
    }
    assert!(
        HttpClient::builder()
            .onion_proxy("socks5://127.0.0.1:1")
            .is_err()
    );
}

#[tokio::test]
async fn a_hidden_host_goes_through_its_proxy_only() {
    let proxy = MockServer::start().await;
    mount(
        &proxy,
        "/x",
        ResponseTemplate::new(200).set_body_string("ok"),
    )
    .await;
    let client = HttpClient::builder()
        .onion_proxy(&proxy.uri())
        .unwrap()
        .build()
        .unwrap();
    let response = client.get("http://hidden.onion/x", None).await.unwrap();
    assert_eq!(response.bytes(10).await.unwrap(), b"ok");
    let error = client.get("http://hidden.i2p/x", None).await.unwrap_err();
    assert_eq!(error.code(), ErrorCode::HttpNetworkUnavailable);
}

#[tokio::test]
async fn a_credential_stays_with_its_origin() {
    let (server, client) = server().await;
    let host = domain_core(&server);
    let credential = Credential::bearer("token-1").unwrap();
    let blob = Hash::of(b"blob");
    let target = format!("http://{OTHER}:{}/signed", server.address().port());
    Mock::given(path(format!("/cmn/blob/{blob}")))
        .and(header("authorization", "Bearer token-1"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", target))
        .mount(&server)
        .await;
    mount(
        &server,
        "/signed",
        ResponseTemplate::new(200).set_body_string("blob"),
    )
    .await;
    let response = open_blob(&client, &host, &blob, Some(&credential))
        .await
        .unwrap();
    assert_eq!(response.bytes(10).await.unwrap(), b"blob");
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests[1].headers.get("authorization").is_none());
    assert_eq!(format!("{credential:?}"), "Credential(***)");
}

#[tokio::test]
async fn a_redirect_follows_the_url_policy() {
    let (server, client) = server().await;
    let base = format!("http://{HOST}:{}", server.address().port());
    for (from, to, code) in [
        ("/a", "http://example.com/x", ErrorCode::InsecureUrl),
        ("/b", "https://127.0.0.1/x", ErrorCode::PrivateAddress),
        ("/c", "file:///etc/passwd", ErrorCode::InsecureUrl),
        ("/d", "/d", ErrorCode::HttpStatus),
    ] {
        let response = ResponseTemplate::new(302).insert_header("location", to);
        mount(&server, from, response).await;
        let error = client
            .get(&format!("{base}{from}"), None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), code, "{to}");
    }
}

#[tokio::test]
async fn refusals_are_distinguishable() {
    let (server, client) = server().await;
    let base = format!("http://{HOST}:{}", server.address().port());
    for (status, code, retryable) in [
        (401, ErrorCode::HttpAuthenticationRequired, false),
        (402, ErrorCode::HttpPaymentRequired, false),
        (403, ErrorCode::HttpForbidden, false),
        (404, ErrorCode::HttpNotFound, false),
        (429, ErrorCode::HttpRateLimited, true),
        (503, ErrorCode::HttpStatus, true),
    ] {
        mount(
            &server,
            &format!("/{status}"),
            ResponseTemplate::new(status),
        )
        .await;
        let error = client
            .get(&format!("{base}/{status}?signature=secret"), None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), code);
        assert_eq!(error.http_status(), Some(status));
        assert_eq!(error.is_retryable(), retryable);
        assert!(!error.to_string().contains("secret"));
    }
}

#[tokio::test]
async fn a_body_is_limited() {
    let (server, client) = server().await;
    mount(
        &server,
        "/x",
        ResponseTemplate::new(200).set_body_string("0123456789"),
    )
    .await;
    let url = format!("http://{HOST}:{}/x", server.address().port());
    assert!(
        client
            .get(&url, None)
            .await
            .unwrap()
            .bytes(10)
            .await
            .is_ok()
    );
    let error = client
        .get(&url, None)
        .await
        .unwrap()
        .bytes(9)
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::ResponseTooLarge);
}

#[tokio::test]
async fn synapse_requests_and_errors() {
    let (server, http) = server().await;
    let synapse = SynapseClient::new(http, &format!("{}/", server.uri()), None);
    Mock::given(method("GET"))
        .and(path("/synapse/search"))
        .and(query_param("q", "a b&c"))
        .respond_with(ok(&json!({"kind": "result", "result": {"spores": []}})))
        .mount(&server)
        .await;
    let query = SearchQuery {
        text: "a b&c",
        ..Default::default()
    };
    assert!(synapse.search(&query).await.unwrap().is_empty());

    let refused =
        json!({"kind": "error", "error": {"code": "signature_invalid", "message": "no\u{7}pe"}});
    mount(
        &server,
        "/synapse/pulse",
        ResponseTemplate::new(400).set_body_json(refused),
    )
    .await;
    let error = synapse.pulse(&json!({})).await.unwrap_err();
    assert!(
        error.message().contains("(signature_invalid: nope)"),
        "{error}"
    );
}

/// An `https` address must open a TLS connection, whatever features the application enables
/// on its own HTTP library.
#[tokio::test]
async fn https_starts_a_tls_handshake() {
    use std::io::Read;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let first_byte = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        byte[0]
    });
    let http = HttpClient::builder().build().unwrap();
    let client = SynapseClient::new(http, &url, None);
    // The server hangs up, so only the handshake can be observed.
    assert!(client.health().await.is_err());
    let handshake_record = 0x16;
    assert_eq!(first_byte.join().unwrap(), handshake_record);
}
