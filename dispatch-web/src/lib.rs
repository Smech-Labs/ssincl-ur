//! `dispatch-web` -- browser-facing surface for the dispatch daemon.
//!
//! Listens on a loopback TCP port, serves a static read-only SPA at
//! `/`, and (post-scaffold) reverse-proxies `/api/v1/*` and the SSE
//! endpoints to the dispatcher's Unix domain socket. The daemon
//! stays UDS-only.
//!
//! Spec: `docs/components/dispatch-web.md`.

mod assets;
mod config;
mod error;
mod proxy;
mod server;

pub use config::{Config, load_config};
pub use error::Error;
pub use server::Server;
