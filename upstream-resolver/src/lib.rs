//! upstream-resolver -- stateless tool-provider for resolving a
//! package's missing upstream URL.
//!
//! Exposes four deterministic helpers over an MCP endpoint
//! ([`mcp`]) and a thin HTTP/UDS API ([`http`]):
//!
//! - `suggest_urls` -- expand mirror-convention templates ([`convention`])
//! - `probe_url`    -- existence + checksum/sig discovery ([`probe`])
//! - `sig_inspect`  -- read a detached signature's issuer ([`keycache`])
//! - `key_lookup`   -- resolve a fingerprint to an armored key, cache it
//!
//! The crate never touches designer's journal: the agent still uses
//! designer-mcp for the `upstream_url_missing` queue and the
//! `seed_attach_upstream` write. Both adapters call the shared
//! wire-agnostic [`core::Engine`].

#![forbid(unsafe_code)]

pub mod config;
pub mod convention;
pub mod core;
pub mod error;
pub mod http;
pub mod keycache;
pub mod layout;
pub mod mcp;
pub mod probe;

#[cfg(test)]
mod testutil;

pub use config::Config;
pub use core::{Engine, ToolError};
pub use error::Error;
pub use layout::DataDirs;
pub use probe::{Fetcher, UreqFetcher};
