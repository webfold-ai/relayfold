//! `relayfold-control` — a fleet-management control plane for relayfold-based proxy instances:
//! dialkey-signed registry, heartbeat expiry, signed config push, durable append log.
//!
//! Built from scratch for OUR proxy stack (relayfold/bedrock/biota) on `servelet` (HTTP) and
//! `iotadb-log` (durability), as a Rust alternative to zentinel's Elixir/Phoenix control plane.
//!
//! # What it guarantees
//!
//! * **Identity** ([`auth`]): register, heartbeat and config push each carry a signature by a
//!   dialkey-derived Ed25519 key over `(method, path, body hash, timestamp, nonce)`. `register`
//!   binds `id -> public key`, first register wins; only that key may heartbeat the id.
//! * **Replay protection** ([`auth::NonceWindow`]): bounded nonce window plus a timestamp skew
//!   limit, both against an injected [`clock::Clock`]; deterministic.
//! * **Signed config** ([`config`]): pushes are signed by a control-plane key and carry a
//!   persisted, strictly increasing `config_version`; [`config::verify_config`] is the pure
//!   instance-side check.
//! * **Liveness** ([`liveness`]): a pure fold with a configurable TTL; an instance with no
//!   heartbeat inside the TTL is not healthy in `list()`.
//! * **Durability** ([`store`]): an error-returning append path on `iotadb-log`; identities, bound
//!   keys and `config_version` survive restart; a torn tail is truncated on open.
//! * **Enrollment** ([`plane`]): `register` and `GET /instances` need a signer on the allowlist
//!   (`ControlConfig::enrolled_keys`; empty = closed). A refused register is logged durably.
//! * **Compaction** ([`compaction`], [`store`]): snapshot + truncate, crash-safe at every step,
//!   `replay(snapshot + tail) == replay(full log)`, replay window and audit trail preserved.
//! * **Checkable** ([`stages`], [`conformance`]): every decision point can be swapped for a wrong
//!   one, and one checker judges the real implementation and its mutants.
//!
//! # Not built (disclosed)
//!
//! * **Enrollment is a static allowlist**, changed by restart; no per-id scoping, expiry or
//!   runtime revocation, and an already-bound instance keeps heartbeating after its key is removed.
//! * **Plain HTTP.** Requests are authenticated and configs are signed, but nothing is encrypted;
//!   a signed config is integrity-protected, not confidential. No TLS/mTLS.
//! * **The nonce window is persisted only at compaction.** Nonces accepted since the last snapshot
//!   are memory-only; a restart is covered for those by rejecting timestamps older than the
//!   process start. An authenticated key can still fill the (bounded) window and make others
//!   wait (429) until entries age out of the skew window.
//! * **Compaction pauses the plane** while it runs and writes full (not incremental) snapshots;
//!   the crash tests use a POSIX durability model, not a real power cut.
//! * No multi-tenant dashboards, canary/staged rollout, RBAC'd admin UI, or auto-discovery. What
//!   an instance does with a verified config is the instance's job.

pub mod addr;
pub mod app;
pub mod auth;
pub mod clock;
pub mod compaction;
pub mod config;
pub mod conformance;

pub mod dto;
pub mod json;
pub mod liveness;
pub mod plane;
pub mod stages;
pub mod store;

pub use addr::{AddrError, AddrPolicy, IpNet};
pub use app::{router, serve_on, AppState};
pub use clock::{Clock, ManualClock, SystemClock};
pub use plane::{ControlConfig, ControlError, ControlPlane};
pub use stages::Stages;
