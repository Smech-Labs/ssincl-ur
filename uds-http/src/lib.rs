//! Synchronous HTTP/1.1 over Unix domain sockets, both directions.
//!
//! Client: one request per fresh connection, Content-Length and
//! chunked response framing, SSE streaming, body allocation bounded
//! by a configurable cap. Server: N-worker accept loop over tiny_http
//! with per-request panic isolation.
//!
//! Sync only by design; the async proxy in dispatch-web is the
//! sanctioned divergence (see docs/design/foundations.md).

// Narrowed from `forbid` for exactly one thing: adopting the listening
// descriptor systemd passes. `FromRawFd` has no safe form, and the
// alternative -- every service chmod/chgrp-ing its own socket after
// binding -- puts the same logic in five crates. The single
// `#[allow]` is in `activation`, with its safety argument.
#![deny(unsafe_code)]

mod activation;
mod client;
pub mod cli;
mod error;
#[cfg(feature = "fuzz")]
pub mod fuzz;
mod server;
mod sse;

pub use client::{Client, DEFAULT_MAX_BODY, DEFAULT_TIMEOUT, Response};
pub use activation::listener_from_env;
pub use error::Error;
pub use server::{HttpResponse, ServerHandle, serve_unix};
pub use tiny_http;
