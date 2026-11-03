//! Synchronous HTTP/1.1 over Unix domain sockets, both directions.
//!
//! Client: one request per fresh connection, Content-Length and
//! chunked response framing, SSE streaming, body allocation bounded
//! by a configurable cap. Server: N-worker accept loop, one request
//! per connection, with per-request panic isolation.
//!
//! Sync only by design; the async proxy in dispatch-web is the
//! sanctioned divergence (see docs/design/foundations.md).

// deny, not forbid: activation adopts systemd's fd via FromRawFd.
#![deny(unsafe_code)]

mod activation;
mod client;
pub mod cli;
mod error;
#[cfg(feature = "fuzz")]
pub mod fuzz;
mod http_util;
mod request;
mod server;
mod sse;
#[cfg(feature = "testserver")]
pub mod testserver;

pub use client::{Client, DEFAULT_MAX_BODY, DEFAULT_TIMEOUT, Response};
pub use activation::listener_from_env;
pub use error::Error;
pub use http_util::{
    MAX_REQUEST_BODY, MISSING_AUTHORIZATION, Refusal, authorization, guard, pct_decode,
    pct_decode_bytes, query_param, query_param_decoded, read_body,
};
pub use request::{MAX_BODY, MAX_HEAD, Request};
pub use server::{HttpResponse, ServerHandle, serve_unix};
#[cfg(feature = "testserver")]
pub use testserver::{TestRequest, TestResponse, TestServer};
