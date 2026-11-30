# relayfold

![relayfold](assets/social-card.png)

A Rust workspace of building blocks for a reverse proxy: upstream selection with health checks, time-aware access relationships, a fleet control plane, a crash-isolated plugin protocol, config converters and a Helm chart.

## Status

Research preview, version 0.1.0. There is no release yet; use the crates by path or git revision. The core crate forwards no HTTP traffic. A standalone proxy binary exists in `relayfold-helm/proxy-runtime/` for the Helm chart to deploy. This README change did not build or run anything (not verified).

## What it does

A reverse proxy forwards requests. nginx, HAProxy and Envoy do that well, but you configure them with files and cannot ask them questions from your own program. relayfold is a set of libraries that you call from your own program instead.

- **`relayfold`**: chooses an upstream for a route. It supports consistent-hash and weighted choice, and uses both active and passive health information. It also stores access relationships in the style of Google's Zanzibar paper ("may this subject do this to that object?"). Each relationship has a validity window, a reason and a weight. A relationship is marked invalid, not deleted, so you can ask what held at an earlier time.
- **`relayfold-control`**: a control plane for a fleet of proxy instances. It registers instances, tracks heartbeats and pushes configuration. Calls are signed, the enrolment allowlist is closed by default, and the log is compacted into a snapshot that is checked when it is opened.
- **`relayfold-agents`**: a protocol for running security checks in a separate process over a socket, so a faulty check cannot crash the proxy. It includes a Rust SDK.
- **`relayfold-convert`**: reads nginx and HAProxy configuration and writes the relayfold YAML route format.
- **`relayfold-bench`**: a load generator that measures latency.
- **`relayfold-helm`**: a Helm chart, a values checker (`relayfold-chart-tool`) and the standalone proxy binary (`relayfold-proxy-runtime`).

Each member has its own README with detail.

## Quick start

From the repository's earlier README and `Cargo.toml`. Not verified.

```sh
cargo build --workspace
cargo test --workspace
cargo run -p relayfold-bench --release -- / 10 8 name=host:port   # load-test a running server
```

The workspace depends on `servelet`, `transport`, `iotadb`, `wirefold` and `apeiron` by pinned git revision. Every `cargo` command needs network access to fetch them. `iotadb` is a private repository, so a build needs access to it.

To use the core as a library:

```toml
[dependencies]
relayfold = { git = "https://github.com/webfold-ai/relayfold", rev = "<pin>" }
```

## Scope and non-goals

- The `relayfold` crate has no request forwarding: no connection pool, no streaming bodies.
- The latency estimate is a running mean. It is not a full Kalman filter.
- Request affinity is by path, not by client IP.
- It is not a drop-in replacement for nginx, HAProxy or Envoy.
- No performance numbers are claimed here.

## Licence

Apache-2.0, declared in each member's `Cargo.toml`. See [`LICENSE`](LICENSE).

## Attribution

The relationship model follows the published Zanzibar paper from Google. The converters read nginx and HAProxy formats.

## Security contact

Report vulnerabilities privately through GitHub's "Report a vulnerability" form, or email security@webfold.ai. See [`SECURITY.md`](SECURITY.md). Do not open a public issue.
