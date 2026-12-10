//! SSRF regression: an instance supplies its own address, and an admin config push makes the
//! control plane POST to it. These tests prove the address is refused both when it arrives and
//! when it is about to be contacted, and that a legitimate instance still receives its config.

mod common;

use common::*;
use relayfold_control::auth::{public_key_of, Signer};
use relayfold_control::store::{Record, RecordSink};
use relayfold_control::{AddrPolicy, AppState, ManualClock};
use servelet_client::Client;
use servelet_core::StatusCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use wirefold::codec::syntax::{parse_surface, AsTerm, Surface, SyntaxTerm};

fn term_of(body: &str) -> SyntaxTerm {
    parse_surface(Surface::Json, body).expect("valid JSON response")
}

fn field<'a>(term: &'a SyntaxTerm, key: &str) -> &'a SyntaxTerm {
    let SyntaxTerm::Bu(fields) = term else {
        panic!("expected an object, got {term:?}")
    };
    fields
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
        .unwrap_or_else(|| panic!("missing field {key}"))
}

/// A tiny origin that answers every request with 200, and counts how many it saw.
async fn spawn_counting_origin() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                // Read the whole request before answering: closing early is a reset, not a reply.
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                let head =
                                    String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                                let len = head
                                    .lines()
                                    .find_map(|l| l.strip_prefix("content-length:"))
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                                    .unwrap_or(0);
                                if buf.len() >= end + 4 + len {
                                    break;
                                }
                            }
                        }
                    }
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
            });
        }
    });
    (format!("http://127.0.0.1:{port}"), hits)
}

/// At accept time: addresses aimed at internal services are a 400, and a normal instance
/// address is accepted. Compiles and runs against the pre-fix code too (no policy API here):
/// before the fix every one of these registers successfully.
#[tokio::test(flavor = "multi_thread")]
async fn internal_instance_addresses_are_refused_at_registration() {
    let s = spawn_control(config()).await;
    let client = Client::new();
    let a = Signer::from_dialkey(DK_A);

    for addr in [
        "http://169.254.169.254",         // cloud metadata (link-local)
        "http://localhost:8080",          // local by name
        "http://[::1]:9001",              // IPv6 loopback: not on the harness's allowlist
        "http://0.0.0.0:9001",            // unspecified
        "file:///etc/passwd",             // not an HTTP origin
        "http://user:pw@127.0.0.1:9001",  // userinfo
        "http://127.0.0.1:9001?config=1", // a query, so the push URL would not be the origin
    ] {
        let resp = post_signed(
            &client,
            &s.base,
            &a,
            "/register",
            &register_body("proxy-ssrf", addr),
            START,
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "{addr} must be refused"
        );
    }

    // The control: a legitimate address on the harness's allowlisted loopback is accepted.
    let ok = post_signed(
        &client,
        &s.base,
        &a,
        "/register",
        &register_body("proxy-legit", "http://127.0.0.1:9001"),
        START,
    )
    .await;
    assert!(ok.status().is_success(), "got {}", ok.status());
}

/// At connect time: a registry record written before the policy existed (or by a build without
/// it) must not be contacted by an admin's push. The record is seeded straight into the durable
/// log, exactly as an older control plane would have written it.
#[tokio::test(flavor = "multi_thread")]
async fn a_registered_internal_address_is_never_contacted_by_a_config_push() {
    let dir = tempdir("ssrf");
    let (origin, hits) = spawn_counting_origin().await;

    let (_, mut sink) = relayfold_control::store::open(dir.path()).expect("open the durable log");
    sink.append(
        &Record::Registered {
            id: "legacy-internal".into(),
            addr: origin.clone(),
            version: "0.1.0".into(),
            key: public_key_of(DK_A),
        }
        .encode(),
    )
    .expect("append the seeded record");
    drop(sink);

    // The shipped default policy: no explicit networks, so loopback is refused.
    let mut cfg = config();
    cfg.addr_policy = AddrPolicy::new();
    let clock = ManualClock::new(START);
    let state = AppState::open(dir.path(), cfg, Arc::new(clock.clone())).expect("open");
    let base = spawn_on(relayfold_control::router(state)).await;

    let client = Client::new();
    let admin = Signer::from_dialkey(DK_ADMIN);
    let resp = post_signed(
        &client,
        &base,
        &admin,
        "/config/push",
        r#"{"target":"*","config":"x"}"#,
        START,
    )
    .await;
    assert!(resp.status().is_success());
    let text = resp.text().await.unwrap();
    let SyntaxTerm::Fourth(items) = term_of(&text) else {
        panic!("expected a JSON array, got {text}")
    };
    assert_eq!(items.len(), 1, "{text}");
    assert_eq!(
        field(&items[0], "ok"),
        &false.to_term(),
        "the delivery must report a refusal: {text}"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "the internal origin must never have been contacted"
    );
}

/// The harness's explicit allowlist is what makes a loopback instance deliverable, so the
/// refusal above is the policy and not a broken push path.
#[tokio::test(flavor = "multi_thread")]
async fn an_explicitly_allowlisted_address_still_receives_its_config() {
    let s = spawn_control(config()).await;
    let (origin, hits) = spawn_counting_origin().await;
    let client = Client::new();
    let a = Signer::from_dialkey(DK_A);
    post_signed(
        &client,
        &s.base,
        &a,
        "/register",
        &register_body("proxy-allowed", &origin),
        START,
    )
    .await;
    let admin = Signer::from_dialkey(DK_ADMIN);
    let resp = post_signed(
        &client,
        &s.base,
        &admin,
        "/config/push",
        r#"{"target":"proxy-allowed","config":"x"}"#,
        START,
    )
    .await;
    let text = resp.text().await.unwrap();
    assert!(text.contains("delivered"), "{text}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}
