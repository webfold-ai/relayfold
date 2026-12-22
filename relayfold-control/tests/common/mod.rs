//! Shared helpers for the integration tests: a scratch dir under cargo's target tmpdir (not the
//! system temp dir), a real servelet-h1 server on an ephemeral loopback port, and a signing client.
#![allow(dead_code)]

use relayfold_control::auth::{public_key_of, Signer};
use relayfold_control::{
    router, serve_on, AddrPolicy, AppState, ControlConfig, IpNet, ManualClock,
};
use servelet_client::Client;
use servelet_core::{HeaderValue, Response};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub const START: i64 = 1_700_000_000;
// Labelled test dialkeys — literals for tests, never real credentials.
pub const DK_CONTROL: &str = "http-test-control-plane";
pub const DK_ADMIN: &str = "http-test-admin";
pub const DK_A: &str = "http-test-instance-a";
pub const DK_B: &str = "http-test-instance-b";
pub const DK_C: &str = "http-test-instance-c";
/// Signs validly, is enrolled nowhere.
pub const DK_OUTSIDER: &str = "http-test-outsider";

static NEXT: AtomicU64 = AtomicU64::new(0);

pub struct TempDir(PathBuf);

impl TempDir {
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn tempdir(tag: &str) -> TempDir {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "relayfold-control-{tag}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&path).expect("create scratch dir");
    TempDir(path)
}

/// The three instance keys are enrolled; the admin key and `DK_OUTSIDER` are not.
///
/// The address policy is the harness's own explicit allowance: every server and mock instance
/// in these tests is on loopback, which the shipped default refuses (that default has its own
/// tests in `addr_policy.rs` and in the `addr` module).
pub fn config() -> ControlConfig {
    let mut cfg =
        ControlConfig::new(DK_CONTROL, vec![public_key_of(DK_ADMIN)]).with_enrolled(vec![
            public_key_of(DK_A),
            public_key_of(DK_B),
            public_key_of(DK_C),
        ]);
    cfg.addr_policy = harness_addr_policy();
    cfg
}

/// Allow loopback (every server and mock instance here) and the private range the randomized
/// compaction histories register. An explicit allowlist, not the shipped default.
pub fn harness_addr_policy() -> AddrPolicy {
    AddrPolicy::from_networks([
        IpNet::parse("127.0.0.0/8").expect("static network"),
        IpNet::parse("10.0.0.0/8").expect("static network"),
    ])
}

pub struct Server {
    pub base: String,
    pub clock: ManualClock,
    pub state: AppState,
    pub dir: TempDir,
}

/// Bind `127.0.0.1:0` *before* spawning, so the port is known and nothing races a sleep.
pub async fn spawn_on(router: servelet_router::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
    assert_ne!(port, 0, "an ephemeral port must have been assigned");
    tokio::spawn(async move {
        let _ = serve_on(listener, router).await;
    });
    format!("http://127.0.0.1:{port}")
}

pub async fn spawn_control(cfg: ControlConfig) -> Server {
    let dir = tempdir("http");
    let clock = ManualClock::new(START);
    let state = AppState::open(dir.path(), cfg, Arc::new(clock.clone())).expect("AppState::open");
    let base = spawn_on(router(state.clone())).await;
    Server {
        base,
        clock,
        state,
        dir,
    }
}

pub struct Signed {
    pub path: &'static str,
    pub body: String,
    pub headers: [(&'static str, String); 4],
}

impl Signed {
    pub fn new(signer: &Signer, path: &'static str, body: &str, ts: i64) -> Signed {
        Signed {
            path,
            body: body.to_string(),
            headers: signer.sign_now("POST", path, body.as_bytes(), ts).pairs(),
        }
    }

    pub async fn send(&self, client: &Client, base: &str) -> Response {
        let mut rb = client
            .post(format!("{base}{}", self.path))
            .body(self.body.clone());
        for (name, value) in &self.headers {
            rb = rb.header(*name, header_value(value));
        }
        rb.send().await.expect("request must complete")
    }
}

pub async fn post_signed(
    client: &Client,
    base: &str,
    signer: &Signer,
    path: &'static str,
    body: &str,
    ts: i64,
) -> Response {
    Signed::new(signer, path, body, ts).send(client, base).await
}

/// `GET /instances`, signed by `signer`.
pub async fn get_signed_instances(
    client: &Client,
    base: &str,
    signer: &Signer,
    ts: i64,
) -> Response {
    let mut rb = client.get(format!("{base}/instances"));
    for (name, value) in signer.sign_now("GET", "/instances", b"", ts).pairs() {
        rb = rb.header(name, header_value(&value));
    }
    rb.send().await.expect("request must complete")
}

/// A signed pair's value as a `HeaderValue`: servelet v0.1.1 keeps only the fallible
/// `TryFrom<&str>` / `TryFrom<String>` conversions.
pub fn header_value(v: &str) -> HeaderValue {
    HeaderValue::try_from(v).expect("a signed header value is valid")
}

pub fn register_body(id: &str, addr: &str) -> String {
    format!(r#"{{"id":"{id}","addr":"{addr}","version":"0.1.0"}}"#)
}
